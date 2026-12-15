"""patch-ledger adapter tests (need a patch-ledger checkout: see the plugin_registry fixture).

Every input is built here or taken from tests/fixtures (tiny_pe.bin: headers at file 0..0x200 mapped at
0x140000000, .text at file 0x200..0x400 mapped at 0x140001000, code ``31 c0 c3``).  Tests that read system
binaries are gated behind BN_ORCH_REAL_BINARIES.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import struct
import sys

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import patch_ledger
from bn_orchestrator.adapters.base import StrictValidator
from bn_orchestrator.manifest import load_fragments
from conftest import TINY_PE
from realbin import requires_real_binaries

PLUGIN = "patch-ledger"
TOOL_NAMES = [
    "patch-ledger.diff",
    "patch-ledger.parse_patch_file",
    "patch-ledger.convert_patch_file",
    "patch-ledger.verify_patches",
    "patch-ledger.encode_patches",
]
IMAGE_BASE = 0x140000000
TEXT_SEGMENT = {"address": "0x140001000", "file_offset": 0x200, "size": 0x200}
HEADER_SEGMENT = {"address": "0x140000000", "file_offset": 0, "size": 0x200}

with open(TINY_PE, "rb") as _handle:
    ORIGINAL = _handle.read()


def patched_pe() -> bytes:
    """tiny_pe with three changes: a header byte, the first two code bytes, and a byte of .text padding."""
    data = bytearray(ORIGINAL)
    data[0x10] = 0x41  # was 00 (DOS header)
    data[0x200:0x202] = b"\x90\x90"  # was 31 c0 (xor eax, eax)
    data[0x300] = 0xCC  # was 00
    return bytes(data)


def ips(*records: bytes, magic: bytes = b"PATCH", eof: bytes = b"EOF", width: int = 3) -> bytes:
    return magic + b"".join(records) + eof


def ips_record(offset: int, data: bytes, width: int = 3) -> bytes:
    return offset.to_bytes(width, "big") + len(data).to_bytes(2, "big") + data


def ledger(*entries: dict) -> bytes:
    return json.dumps({"format": "patch-ledger", "version": 1, "patches": list(entries)}).encode("utf-8")


DIF = (
    "This difference file has been created by IDA\n"
    "\n"
    "tiny_pe.bin\n"
    "00000200: 31 90\n"
    "00000201: C0 90\n"
    "00000300: 00 CC\n"
)
X64DBG_TWO_MODULES = ">app.exe\n1000:31->90\n1001:C0->90\n>other.dll\n2000:00->CC\n"


@pytest.fixture
def reg(plugin_registry):
    return plugin_registry(PLUGIN)


@pytest.fixture
def files(tmp_path):
    def write(name: str, content) -> str:
        path = tmp_path / name
        path.write_bytes(content.encode("utf-8") if isinstance(content, str) else content)
        return str(path)

    return write


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def error(result, code):
    assert result["ok"] is False and result["data"] is None, result
    assert result["error"]["code"] == code, result["error"]
    return result["error"]["message"]


# ---------------------------------------------------------------------------
# tool specifications
# ---------------------------------------------------------------------------

def test_tool_specs_are_valid_and_match_the_manifest():
    assert [spec.name for spec in patch_ledger.TOOLS] == TOOL_NAMES
    for spec in patch_ledger.TOOLS:
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) == set(spec.data_schema["properties"])
        assert spec.input_schema["additionalProperties"] is False
        assert spec.plugin == PLUGIN and len(spec.name) <= 40 and spec.bn_sources == ()
        assert spec.requirement == ("none" if spec.verb == "encode_patches" else "raw_bytes")
    fragment = next(item for item in load_fragments() if item["plugin_id"] == PLUGIN)
    assert fragment["package"] == patch_ledger.PACKAGE == plugins.KNOWN_PLUGINS[PLUGIN]
    assert [(tool["name"], tool["requirement"], tool["bn_sources"]) for tool in fragment["tools"]] == [
        (spec.name, spec.requirement, list(spec.bn_sources)) for spec in patch_ledger.TOOLS
    ]


def test_manifest_file_uses_lf():
    path = os.path.join(os.path.dirname(patch_ledger.__file__), "..", "manifest", "patch-ledger.json")
    with open(path, "rb") as handle:
        assert b"\r" not in handle.read()


def test_tools_answer_plugin_unavailable_without_the_plugin(registry, files):
    patch = files("p.ips", ips(ips_record(0x200, b"\x90")))
    calls = {
        "patch-ledger.diff": {"path": TINY_PE, "patched_path": TINY_PE},
        "patch-ledger.parse_patch_file": {"path": patch},
        "patch-ledger.convert_patch_file": {"path": patch, "target_format": "json"},
        "patch-ledger.verify_patches": {"path": TINY_PE, "patch_path": patch},
        "patch-ledger.encode_patches": {"patches": [{"file_offset": 1, "patched_hex": "90"}], "target_format": "ips"},
    }
    for name, arguments in calls.items():
        assert registry.get(name) is not None
        error(registry.dispatch(name, arguments), "plugin_unavailable")


def test_byte_reader_answers_inside_and_outside_the_data():
    read = patch_ledger._byte_reader(b"\x01\x02")
    assert (read(-1), read(0), read(1), read(2)) == (None, 1, 2, None)


# ---------------------------------------------------------------------------
# patch-ledger.diff
# ---------------------------------------------------------------------------

def test_diff_reports_every_changed_run(reg, files):
    patched = files("patched.bin", patched_pe())
    result = reg.dispatch("patch-ledger.diff", {"path": TINY_PE, "patched_path": patched})
    data = ok(result)
    assert data["identical"] is False and data["segments"] is None and data["export"] is None
    assert data["original"]["name"] == "tiny_pe.bin" and data["original"]["format"] == "pe"
    assert data["patched"]["sha256"] == hashlib.sha256(patched_pe()).hexdigest()
    items = data["patches"]["items"]
    assert [(item["file_offset"], item["size"], item["original"]["hex"], item["patched"]["hex"]) for item in items] == [
        (0x10, 1, "00", "41"),
        (0x200, 2, "31c0", "9090"),
        (0x300, 1, "00", "cc"),
    ]
    assert all(item["address"] is None and item["enabled"] and item["group"] is None for item in items)
    assert data["summary"] == {"patches": 3, "patched_bytes": 4, "with_address": 0, "with_file_offset": 3,
                               "with_original": 3, "enabled": 3, "disabled": 0, "groups": 0}
    assert any("no virtual addresses" in item for item in result["warnings"])
    assert result["meta"]["bytes_read"] == 2048 and len(result["meta"]["inputs"]) == 2


def test_diff_maps_addresses_through_segments_and_pages(reg, files):
    patched = files("patched.bin", patched_pe())
    arguments = {"path": TINY_PE, "patched_path": patched, "segments": [TEXT_SEGMENT], "limit": 2}
    result = reg.dispatch("patch-ledger.diff", arguments)
    data = ok(result)
    assert data["segments"] == 1
    assert [item["address"] for item in data["patches"]["items"]] == [None, "0x140001000"]
    page = data["patches"]
    assert page["total"] == 3 and page["returned"] == 2 and page["next_offset"] == 2
    assert result["meta"]["truncated"] is True
    assert any("outside every supplied segment" in item for item in result["warnings"])
    second = ok(reg.dispatch("patch-ledger.diff", dict(arguments, offset=2)))
    assert second["patches"]["items"][0]["address"] == "0x140001100"
    assert second["patches"]["items"][0]["index"] == 2


def test_diff_encodes_every_format(reg, files):
    patched = files("patched.bin", patched_pe())
    base = {"path": TINY_PE, "patched_path": patched, "segments": [HEADER_SEGMENT, TEXT_SEGMENT]}

    export = ok(reg.dispatch("patch-ledger.diff", dict(base, target_format="ips")))["export"]
    expected = ips(ips_record(0x10, b"\x41"), ips_record(0x200, b"\x90\x90"), ips_record(0x300, b"\xcc"))
    assert export["preview"] == {"hex": expected.hex(), "size": len(expected), "truncated": False}
    assert export["text"] is None and export["sha256"] == hashlib.sha256(expected).hexdigest()
    assert (export["format"], export["title"], export["extension"], export["patches"]) == ("ips", "IPS", ".ips", 3)

    export = ok(reg.dispatch("patch-ledger.diff", dict(base, target_format="dif")))["export"]
    assert export["text"] == (
        "This difference file has been created by Patch Ledger\n\ntiny_pe.bin\n"
        "00000010: 00 41\n00000200: 31 90\n00000201: C0 90\n00000300: 00 CC\n"
    )
    assert export["preview"] is None and export["size"] == len(export["text"])

    arguments = dict(base, target_format="x64dbg", image_base=hex(IMAGE_BASE), module_name="app.exe")
    export = ok(reg.dispatch("patch-ledger.diff", arguments))["export"]
    assert export["text"] == (
        ">app.exe\n0000000000000010:00->41\n0000000000001000:31->90\n0000000000001001:C0->90\n"
        "0000000000001100:00->CC\n"
    )

    first = ok(reg.dispatch("patch-ledger.diff", dict(base, target_format="json")))["export"]
    second = ok(reg.dispatch("patch-ledger.diff", dict(base, target_format="json")))["export"]
    assert first == second  # numbered ids: the same input gives the same document
    document = json.loads(first["text"])
    assert [entry["id"] for entry in document["patches"]] == ["patch-1", "patch-2", "patch-3"]
    assert document["patches"][1] == {"id": "patch-2", "addr": 0x140001000, "file_offset": 0x200, "original": "31c0",
                                      "patched": "9090", "group": "", "note": "", "enabled": True}


def test_diff_x64dbg_output_needs_image_base_and_addresses(reg, files):
    patched = files("patched.bin", patched_pe())
    base = {"path": TINY_PE, "patched_path": patched, "target_format": "x64dbg"}
    message = error(reg.dispatch("patch-ledger.diff", base), "invalid_input")
    assert "pass image_base" in message
    result = reg.dispatch("patch-ledger.diff", dict(base, image_base=IMAGE_BASE))
    data = ok(result)
    assert data["export"]["patches"] == 0 and data["export"]["text"] == ">tiny_pe.bin\n"
    assert any("3 difference(s) have no virtual address" in item for item in result["warnings"])
    assert any("no patch could be written" in item for item in result["warnings"])


def test_diff_of_identical_and_empty_files(reg, files):
    data = ok(reg.dispatch("patch-ledger.diff", {"path": TINY_PE, "patched_path": TINY_PE}))
    assert data["identical"] is True and data["patches"]["total"] == 0
    empty = files("empty.bin", b"")
    result = reg.dispatch("patch-ledger.diff", {"path": empty, "patched_path": files("empty2.bin", b"")})
    assert ok(result)["identical"] is True and "both files are empty" in result["warnings"]
    result = reg.dispatch("patch-ledger.diff", {"path": TINY_PE, "patched_path": TINY_PE, "target_format": "ips"})
    assert ok(result)["export"]["preview"]["hex"] == b"PATCHEOF".hex()


def test_diff_refuses_files_of_different_sizes(reg, files):
    truncated = files("truncated.bin", patched_pe()[:700])
    result = reg.dispatch("patch-ledger.diff", {"path": TINY_PE, "patched_path": truncated})
    message = error(result, "invalid_input")
    assert "tiny_pe.bin has 1024 bytes but truncated.bin has 700" in message
    assert result["error"]["details"] == {"original_size": 1024, "patched_size": 700}


def test_diff_joins_runs_across_chunks_and_stops_at_the_run_cap(reg, files, monkeypatch):
    monkeypatch.setattr(patch_ledger, "DIFF_CHUNK", 0x100)
    data = bytearray(ORIGINAL)
    data[0xF0:0x110] = b"\xaa" * 0x20  # crosses the 0x100 chunk boundary
    joined = ok(reg.dispatch("patch-ledger.diff", {"path": TINY_PE, "patched_path": files("a.bin", bytes(data))}))
    assert [(item["file_offset"], item["size"]) for item in joined["patches"]["items"]] == [(0xF0, 0x20)]

    monkeypatch.setattr(patch_ledger, "MAX_DIFF_RUNS", 2)
    noisy = bytes(byte ^ (index % 2) for index, byte in enumerate(ORIGINAL))  # every other byte differs
    result = reg.dispatch("patch-ledger.diff", {"path": TINY_PE, "patched_path": files("b.bin", noisy)})
    assert ok(result)["patches"]["total"] == 2  # the cap is exact, not rounded up to a chunk
    assert result["meta"]["truncated"] is True
    assert any("stopped at file offset 0x4" in item for item in result["warnings"])

    # the cap is also enforced (and reported) when it is reached in the last (here: only) chunk
    monkeypatch.setattr(patch_ledger, "DIFF_CHUNK", 1 << 20)
    result = reg.dispatch("patch-ledger.diff", {"path": TINY_PE, "patched_path": files("b.bin", noisy)})
    assert ok(result)["summary"]["patches"] == 2 and result["meta"]["truncated"] is True

    monkeypatch.setattr(patch_ledger, "MAX_DIFF_RUNS", 3)  # exactly as many runs as the cap: complete
    few = bytearray(ORIGINAL)
    few[1] ^= 1
    few[3] ^= 1
    few[5] ^= 1
    result = reg.dispatch("patch-ledger.diff", {"path": TINY_PE, "patched_path": files("c.bin", bytes(few))})
    assert ok(result)["summary"]["patches"] == 3 and result["meta"]["truncated"] is False


def test_diff_rejects_invalid_segments(reg, files):
    patched = files("patched.bin", patched_pe())
    segment = {"address": "0xffffffffffffffff", "file_offset": 0, "size": 2}
    result = reg.dispatch("patch-ledger.diff", {"path": TINY_PE, "patched_path": patched, "segments": [segment]})
    assert "segments[0] is not a valid segment" in error(result, "invalid_input")
    assert result["error"]["details"] == {"path": "$.segments[0]"}


def test_diff_reports_ips_offsets_that_do_not_fit(reg, files):
    big = bytearray(0x1000001)
    changed = bytearray(big)
    changed[0x1000000] = 1
    arguments = {"path": files("big.bin", bytes(big)), "patched_path": files("big2.bin", bytes(changed)),
                 "target_format": "ips"}
    message = error(reg.dispatch("patch-ledger.diff", arguments), "invalid_input")
    assert "cannot be written as IPS" in message and "IPS32" in message
    arguments["target_format"] = "ips32"
    assert ok(reg.dispatch("patch-ledger.diff", arguments))["export"]["patches"] == 1


# ---------------------------------------------------------------------------
# patch-ledger.parse_patch_file
# ---------------------------------------------------------------------------

def test_patch_files_beyond_the_document_limit_are_refused(plugin_registry, files):
    small_limit = plugin_registry(PLUGIN, max_document_bytes=64 * 1024)
    big = ips(*[ips_record(0x100 + 4 * index, b"\x90") for index in range(12_000)])  # about 72 KB
    result = small_limit.dispatch("patch-ledger.parse_patch_file", {"path": files("big.ips", big)})
    assert result["error"]["code"] == "limit_exceeded", result["error"]
    assert "BN_ORCH_MAX_DOCUMENT_BYTES" in result["error"]["message"]
    assert result["error"]["details"] == {"size": len(big), "max_bytes": 64 * 1024}
    fits = ips(ips_record(0x200, b"\x90\x90"))
    assert small_limit.dispatch("patch-ledger.parse_patch_file", {"path": files("small.ips", fits)})["ok"] is True


def test_parse_ips_with_rle(reg, files):
    rle = b"\x00\x03\x00" + b"\x00\x00" + b"\x00\x04" + b"\xcc"  # offset 0x300, size 0 (RLE), run 4, value cc
    content = ips(ips_record(0x200, b"\x90\x90"), rle)
    result = reg.dispatch("patch-ledger.parse_patch_file", {"path": files("p.ips", content)})
    data = ok(result)
    assert data["source"] == {"format": "ips", "title": "IPS", "detected": True, "modules": [], "module": None,
                              "image_base": None}
    assert [(item["file_offset"], item["address"], item["patched"]["hex"], item["original"])
            for item in data["patches"]["items"]] == [(0x200, None, "9090", None), (0x300, None, "cccccccc", None)]
    assert data["summary"]["patched_bytes"] == 6 and data["summary"]["with_original"] == 0
    assert data["conflicts"] == {"total": 0, "exact": True, "pairs": []}
    assert data["file"]["format"] == "raw" and result["meta"]["bytes_read"] == len(content)


def test_parse_ips32_dif_and_bom(reg, files):
    content = ips(ips_record(0x01000000, b"\x01", width=4), magic=b"IPS32", eof=b"EEOF")
    data = ok(reg.dispatch("patch-ledger.parse_patch_file", {"path": files("p.ips32", content)}))
    assert data["source"]["format"] == "ips32" and data["patches"]["items"][0]["file_offset"] == 0x01000000

    data = ok(reg.dispatch("patch-ledger.parse_patch_file", {"path": files("p.dif", "\ufeff\n" + DIF)}))
    assert data["source"]["format"] == "dif"
    assert [(item["file_offset"], item["original"]["hex"], item["patched"]["hex"])
            for item in data["patches"]["items"]] == [(0x200, "31c0", "9090"), (0x300, "00", "cc")]
    assert data["summary"]["with_original"] == 2


def test_parse_json_ledger_with_layers_groups_and_notes(reg, files):
    content = ledger(
        {"id": "a", "addr": 0x140001000, "file_offset": 0x200, "original": "31c0", "patched": "9090",
         "group": "nop", "note": "skip xor", "enabled": True},
        {"id": "b", "addr": 0x140001001, "file_offset": 0x201, "original": "c0", "patched": "cc", "enabled": False},
    )
    result = reg.dispatch("patch-ledger.parse_patch_file", {"path": files("l.json", content), "format": "json"})
    data = ok(result)
    assert data["source"]["format"] == "json" and data["source"]["detected"] is False
    first, second = data["patches"]["items"]
    assert first["address"] == "0x140001000" and first["group"] == "nop" and first["note"] == "skip xor"
    assert second["enabled"] is False and second["group"] is None and second["note"] is None
    assert data["summary"]["enabled"] == 1 and data["summary"]["disabled"] == 1 and data["summary"]["groups"] == 1
    assert data["conflicts"] == {"total": 1, "exact": True, "pairs": [{"first": 0, "second": 1}]}
    assert any("overlap" in item for item in result["warnings"])


def test_parse_lists_at_most_the_conflict_cap(reg, files, monkeypatch):
    monkeypatch.setattr(patch_ledger, "MAX_CONFLICTS_LISTED", 1)
    entries = [{"id": f"p{index}", "addr": None, "file_offset": 0x10, "patched": "90"} for index in range(3)]
    result = reg.dispatch("patch-ledger.parse_patch_file", {"path": files("l.json", ledger(*entries))})
    data = ok(result)
    assert data["conflicts"]["total"] == 3 and len(data["conflicts"]["pairs"]) == 1
    assert result["meta"]["truncated"] is True


def test_parse_x64dbg_modules(reg, files):
    path = files("p.1337", X64DBG_TWO_MODULES)
    message = error(reg.dispatch("patch-ledger.parse_patch_file", {"path": path}), "invalid_input")
    assert "2 modules; pass module to choose one of: app.exe, other.dll" in message

    result = reg.dispatch("patch-ledger.parse_patch_file", {"path": path, "module": "APP.EXE"})
    data = ok(result)
    assert data["source"] == {"format": "x64dbg", "title": "x64dbg 1337", "detected": True,
                              "modules": [{"name": "app.exe", "patches": 1}, {"name": "other.dll", "patches": 1}],
                              "module": "app.exe", "image_base": "0x0"}
    item = data["patches"]["items"][0]
    assert (item["address"], item["file_offset"], item["original"]["hex"], item["patched"]["hex"]) == (
        "0x1000", None, "31c0", "9090")
    assert any("RVAs" in warning for warning in result["warnings"])

    data = ok(reg.dispatch("patch-ledger.parse_patch_file",
                           {"path": path, "module": "other.dll", "image_base": hex(IMAGE_BASE)}))
    assert data["source"]["module"] == "other.dll" and data["source"]["image_base"] == "0x140000000"
    assert data["patches"]["items"][0]["address"] == "0x140002000"

    message = error(reg.dispatch("patch-ledger.parse_patch_file", {"path": path, "module": "nope.dll"}),
                    "invalid_input")
    assert "no patches for module 'nope.dll'" in message


def test_parse_x64dbg_single_module_edge_cases(reg, files, monkeypatch):
    single = files("one.1337", ">app.exe\n1000:31->90\n")
    data = ok(reg.dispatch("patch-ledger.parse_patch_file", {"path": single, "image_base": "0x0"}))
    assert data["source"]["module"] == "app.exe" and data["patches"]["items"][0]["address"] == "0x1000"

    message = error(reg.dispatch("patch-ledger.parse_patch_file",
                                 {"path": single, "image_base": "0xffffffffffffffff"}), "invalid_input")
    assert "image_base 0xffffffffffffffff does not fit these RVAs" in message

    result = reg.dispatch("patch-ledger.parse_patch_file", {"path": files("empty.1337", ">app.exe\n")})
    assert ok(result)["patches"]["total"] == 0
    assert any("holds no patch records" in item for item in result["warnings"])

    monkeypatch.setattr(patch_ledger, "MAX_MODULES_LISTED", 1)
    result = reg.dispatch("patch-ledger.parse_patch_file",
                          {"path": files("two.1337", X64DBG_TWO_MODULES), "module": "app.exe"})
    assert len(ok(result)["source"]["modules"]) == 1 and result["meta"]["truncated"] is True


def test_parse_warns_about_x64dbg_options_for_other_formats(reg, files):
    result = reg.dispatch("patch-ledger.parse_patch_file",
                          {"path": files("p.ips", ips(ips_record(1, b"\x90"))), "module": "a", "image_base": 16})
    assert ok(result)["source"]["image_base"] is None
    assert any("module only applies" in item for item in result["warnings"])
    assert any("image_base only applies" in item for item in result["warnings"])


def test_parse_refuses_files_that_are_not_patch_files(reg, files):
    message = error(reg.dispatch("patch-ledger.parse_patch_file", {"path": TINY_PE}), "unsupported_binary")
    assert "tiny_pe.bin is not a patch file in a supported format" in message and "'pe'" in message
    garbage = files("garbage.bin", bytes(range(256)))
    assert error(reg.dispatch("patch-ledger.parse_patch_file", {"path": garbage}), "unsupported_binary")
    result = reg.dispatch("patch-ledger.parse_patch_file", {"path": files("empty.ips", b"")})
    assert "is empty" in error(result, "unsupported_binary")


def test_parse_with_a_format_the_file_does_not_have(reg, files):
    dif = files("p.dif", DIF)
    message = error(reg.dispatch("patch-ledger.parse_patch_file", {"path": dif, "format": "ips"}),
                    "unsupported_binary")
    assert "p.dif is not IPS data (it looks like IDA DIF): missing PATCH header" in message
    message = error(reg.dispatch("patch-ledger.parse_patch_file", {"path": TINY_PE, "format": "json"}),
                    "unsupported_binary")
    assert "its header is not recognised" in message


def test_parse_reports_damaged_patch_files(reg, files):
    truncated = ips(ips_record(0x200, b"\x90\x90"))[:-5]  # cut inside the record, before EOF
    message = error(reg.dispatch("patch-ledger.parse_patch_file", {"path": files("t.ips", truncated)}),
                    "analysis_failed")
    assert "t.ips looks like IPS data but cannot be read as such" in message
    message = error(reg.dispatch("patch-ledger.parse_patch_file",
                                 {"path": files("bad.dif", "This difference file\n\nx\n00000200: 31\n")}),
                    "analysis_failed")
    assert "not a DIF record" in message
    error(reg.dispatch("patch-ledger.parse_patch_file", {"path": files("bad.json", b'{"version": 2}')}),
          "analysis_failed")
    error(reg.dispatch("patch-ledger.parse_patch_file", {"path": files("bad.1337", ">a\nnot a record\n")}),
          "analysis_failed")


def test_parse_limits(reg, files, monkeypatch):
    content = ledger({"addr": None, "file_offset": 1 << 60, "patched": "90"})
    result = reg.dispatch("patch-ledger.parse_patch_file", {"path": files("far.json", content)})
    assert "beyond 2**53-1" in error(result, "limit_exceeded")
    formats = plugins.import_core(PLUGIN, patch_ledger.PACKAGE, "formats")
    monkeypatch.setattr(formats, "MAX_INPUT_SIZE", 8)
    result = reg.dispatch("patch-ledger.parse_patch_file", {"path": files("p.ips", ips(ips_record(1, b"\x90")))})
    assert "read up to 8 bytes" in error(result, "limit_exceeded")


def test_parse_pages_the_patches(reg, files):
    content = ips(*(ips_record(offset, b"\x90") for offset in range(0, 40, 2)))
    result = reg.dispatch("patch-ledger.parse_patch_file", {"path": files("p.ips", content), "offset": 5, "limit": 5})
    page = ok(result)["patches"]
    assert page["total"] == 20 and [item["index"] for item in page["items"]] == [5, 6, 7, 8, 9]
    assert page["next_offset"] == 10 and result["meta"]["truncated"] is True


def test_parse_schema_rejections(reg, files):
    path = files("p.ips", ips(ips_record(1, b"\x90")))
    error(reg.dispatch("patch-ledger.parse_patch_file", {"path": path, "format": "zip"}), "invalid_input")
    error(reg.dispatch("patch-ledger.parse_patch_file", {"path": path, "limit": 0}), "invalid_input")
    error(reg.dispatch("patch-ledger.parse_patch_file", {"path": path, "extra": 1}), "invalid_input")
    error(reg.dispatch("patch-ledger.parse_patch_file", {}), "invalid_input")


# ---------------------------------------------------------------------------
# patch-ledger.convert_patch_file
# ---------------------------------------------------------------------------

def test_convert_ips_to_dif_needs_original_bytes(reg, files):
    patch = files("p.ips", ips(ips_record(0x200, b"\x90\x90"), ips_record(0x300, b"\xcc")))
    result = reg.dispatch("patch-ledger.convert_patch_file", {"path": patch, "target_format": "dif"})
    data = ok(result)
    assert data["skipped"] == {"disabled": 0, "no_file_offset": 0, "no_address": 0, "no_original": 2}
    assert data["export"]["patches"] == 0 and data["original"] is None
    assert any("original_path adds missing original bytes" in item for item in result["warnings"])

    result = reg.dispatch("patch-ledger.convert_patch_file",
                          {"path": patch, "target_format": "dif", "original_path": TINY_PE})
    data = ok(result)
    assert data["originals_filled"] == 2 and data["originals_mismatched"] == 0
    assert data["original"]["name"] == "tiny_pe.bin" and result["meta"]["bytes_read"] == 1024 + len(
        ips(ips_record(0x200, b"\x90\x90"), ips_record(0x300, b"\xcc")))
    assert data["export"]["text"] == (
        "This difference file has been created by Patch Ledger\n\ntiny_pe.bin\n"
        "00000200: 31 90\n00000201: C0 90\n00000300: 00 CC\n"
    )


def test_convert_dif_to_x64dbg_and_back(reg, files):
    dif = files("p.dif", DIF)
    arguments = {"path": dif, "target_format": "x64dbg", "segments": [TEXT_SEGMENT], "image_base": hex(IMAGE_BASE),
                 "module_name": "tiny.exe"}
    data = ok(reg.dispatch("patch-ledger.convert_patch_file", arguments))
    text = data["export"]["text"]
    assert text == ">tiny.exe\n0000000000001000:31->90\n0000000000001001:C0->90\n0000000000001100:00->CC\n"
    assert data["segments"] == 1 and data["source"]["format"] == "dif"

    back = files("p.1337", text)
    arguments = {"path": back, "target_format": "dif", "segments": [TEXT_SEGMENT], "image_base": hex(IMAGE_BASE)}
    data = ok(reg.dispatch("patch-ledger.convert_patch_file", arguments))
    assert data["export"]["text"].splitlines()[2:] == ["tiny.exe", "00000200: 31 90", "00000201: C0 90",
                                                       "00000300: 00 CC"]

    result = reg.dispatch("patch-ledger.convert_patch_file", {"path": back, "target_format": "ips"})
    assert ok(result)["skipped"]["no_file_offset"] == 2

    data = ok(reg.dispatch("patch-ledger.convert_patch_file", {"path": back, "target_format": "x64dbg"}))
    assert data["export"]["text"] == text  # x64dbg to x64dbg keeps the RVAs (image base 0 both ways)


def test_convert_json_keeps_ids_and_skips_disabled(reg, files):
    content = ledger(
        {"id": "keep", "addr": None, "file_offset": 0x200, "original": "31", "patched": "90"},
        {"id": "off", "addr": None, "file_offset": 0x300, "original": "00", "patched": "cc", "enabled": False},
    )
    path = files("l.json", content)
    data = ok(reg.dispatch("patch-ledger.convert_patch_file", {"path": path, "target_format": "json"}))
    assert [entry["id"] for entry in json.loads(data["export"]["text"])["patches"]] == ["keep", "off"]

    data = ok(reg.dispatch("patch-ledger.convert_patch_file", {"path": path, "target_format": "ips"}))
    assert data["skipped"]["disabled"] == 1 and data["export"]["patches"] == 1
    data = ok(reg.dispatch("patch-ledger.convert_patch_file",
                           {"path": path, "target_format": "ips", "include_disabled": True, "rle": False}))
    assert data["export"]["preview"]["hex"] == ips(ips_record(0x200, b"\x90"), ips_record(0x300, b"\xcc")).hex()

    data = ok(reg.dispatch("patch-ledger.convert_patch_file", {"path": files("p.ips", ips(ips_record(5, b"\x90"))),
                                                                "target_format": "json"}))
    assert json.loads(data["export"]["text"])["patches"][0]["id"] == "patch-1"


def test_convert_reports_recorded_originals_the_file_does_not_hold(reg, files):
    content = ledger({"id": "x", "addr": None, "file_offset": 0x200, "original": "eeee", "patched": "9090"},
                     {"id": "ret", "addr": None, "file_offset": 0x202, "original": "c3", "patched": "cc"},
                     {"id": "far", "addr": None, "file_offset": 0x10000, "patched": "90"})
    result = reg.dispatch("patch-ledger.convert_patch_file",
                          {"path": files("l.json", content), "target_format": "dif", "original_path": TINY_PE})
    data = ok(result)
    assert data["originals_mismatched"] == 1 and data["originals_filled"] == 0
    assert data["export"]["text"].endswith("00000200: EE 90\n00000201: EE 90\n00000202: C3 CC\n")
    assert data["skipped"]["no_original"] == 1  # the patch past the end of the binary has no original bytes
    assert any("does not hold" in item for item in result["warnings"])


def test_convert_errors(reg, files):
    far = files("far.dif", "This difference file\n\nx\n01000000: 00 01\n")
    message = error(reg.dispatch("patch-ledger.convert_patch_file", {"path": far, "target_format": "ips"}),
                    "invalid_input")
    assert "use IPS32" in message
    assert ok(reg.dispatch("patch-ledger.convert_patch_file", {"path": far, "target_format": "ips32"}))
    error(reg.dispatch("patch-ledger.convert_patch_file", {"path": TINY_PE, "target_format": "ips"}),
          "unsupported_binary")
    error(reg.dispatch("patch-ledger.convert_patch_file", {"path": far}), "invalid_input")
    message = error(reg.dispatch("patch-ledger.convert_patch_file",
                                 {"path": far, "target_format": "dif", "module_name": "two\nlines"}), "invalid_input")
    assert "single line" in message


# ---------------------------------------------------------------------------
# patch-ledger.verify_patches
# ---------------------------------------------------------------------------

def test_verify_states(reg, files):
    patch = files("p.dif", DIF)
    data = ok(reg.dispatch("patch-ledger.verify_patches", {"path": TINY_PE, "patch_path": patch}))
    assert data["counts"] == {"applied": 0, "original": 2, "modified": 0, "unreadable": 0}
    assert data["fully_applied"] is False and data["patch_file"]["name"] == "p.dif"
    assert [item["state"] for item in data["patches"]["items"]] == ["original", "original"]
    assert data["patches"]["items"][0]["current"]["hex"] == "31c0"
    result = reg.dispatch("patch-ledger.verify_patches", {"path": TINY_PE, "patch_path": patch, "offset": 1, "limit": 1})
    page = ok(result)["patches"]
    assert [(item["index"], item["file_offset"], item["state"]) for item in page["items"]] == [(1, 0x300, "original")]
    assert page["total"] == 2 and result["meta"]["truncated"] is True

    patched = files("patched.bin", patched_pe())
    data = ok(reg.dispatch("patch-ledger.verify_patches", {"path": patched, "patch_path": patch}))
    assert data["counts"]["applied"] == 2 and data["fully_applied"] is True
    assert all(item["enabled"] for item in data["patches"]["items"])

    mixed = bytearray(patched_pe())
    mixed[0x300] = 0x55
    result = reg.dispatch("patch-ledger.verify_patches", {"path": files("mixed.bin", bytes(mixed)), "patch_path": patch})
    data = ok(result)
    assert [item["state"] for item in data["patches"]["items"]] == ["applied", "modified"]
    assert any("match neither" in item for item in result["warnings"])


def test_verify_unreadable_and_unknown_originals(reg, files):
    patch = files("p.ips", ips(ips_record(0x200, b"\x90\x90"), ips_record(0x2000, b"\x90")))
    result = reg.dispatch("patch-ledger.verify_patches", {"path": TINY_PE, "patch_path": patch})
    data = ok(result)
    assert [item["state"] for item in data["patches"]["items"]] == ["modified", "unreadable"]
    assert data["patches"]["items"][1]["current"] is None
    assert any("past the end of the binary" in item for item in result["warnings"])


def test_verify_x64dbg_needs_segments(reg, files):
    patch = files("p.1337", ">tiny.exe\n1000:31->90\n1001:C0->90\n")
    result = reg.dispatch("patch-ledger.verify_patches", {"path": TINY_PE, "patch_path": patch})
    assert ok(result)["counts"]["unreadable"] == 1
    assert any("pass segments" in item for item in result["warnings"])
    arguments = {"path": files("patched.bin", patched_pe()), "patch_path": patch, "segments": [TEXT_SEGMENT],
                 "image_base": hex(IMAGE_BASE)}
    data = ok(reg.dispatch("patch-ledger.verify_patches", arguments))
    assert data["counts"]["applied"] == 1 and data["patches"]["items"][0]["file_offset"] == 0x200


def test_verify_layers_overlapping_ledger_patches(reg, files):
    content = ledger(
        {"id": "low", "addr": None, "file_offset": 0x200, "original": "31c0", "patched": "9090"},
        {"id": "top", "addr": None, "file_offset": 0x201, "original": "90", "patched": "cc", "enabled": False},
    )
    stacked = bytearray(ORIGINAL)
    stacked[0x200:0x202] = b"\x90\xcc"
    result = reg.dispatch("patch-ledger.verify_patches",
                          {"path": files("s.bin", bytes(stacked)), "patch_path": files("l.json", content)})
    data = ok(result)
    assert [(item["state"], item["enabled"]) for item in data["patches"]["items"]] == [
        ("applied", True), ("applied", False)]  # 'enabled' is the file's flag; the bytes show both layers
    assert data["conflicts"]["total"] == 1


def test_verify_empty_and_garbage_inputs(reg, files):
    patch = files("p.dif", DIF)
    data = ok(reg.dispatch("patch-ledger.verify_patches", {"path": files("empty.bin", b""), "patch_path": patch}))
    assert data["counts"]["unreadable"] == 2
    error(reg.dispatch("patch-ledger.verify_patches", {"path": TINY_PE, "patch_path": TINY_PE}), "unsupported_binary")
    result = reg.dispatch("patch-ledger.verify_patches", {"path": TINY_PE, "patch_path": files("none.1337", ">a\n")})
    assert ok(result)["fully_applied"] is False
    assert any("holds no patches" in item for item in result["warnings"])
    error(reg.dispatch("patch-ledger.verify_patches", {"path": TINY_PE, "patch_path": "relative.ips"}),
          "invalid_path")


# ---------------------------------------------------------------------------
# patch-ledger.encode_patches
# ---------------------------------------------------------------------------

PATCHES = [
    {"address": "0x140001000", "file_offset": 0x200, "original_hex": "31c0", "patched_hex": "9090", "group": "g"},
    {"address": 0x140001100, "file_offset": 0x300, "original_hex": "00", "patched_hex": "cc", "note": "pad"},
]


def test_encode_patches_in_every_format(reg):
    def encode(target, **extra):
        return ok(reg.dispatch("patch-ledger.encode_patches", dict(patches=PATCHES, target_format=target, **extra)))

    data = encode("ips")
    assert data["export"]["preview"]["hex"] == ips(ips_record(0x200, b"\x90\x90"), ips_record(0x300, b"\xcc")).hex()
    assert data["patches"] == 2 and data["conflicts"] == {"total": 0, "exact": True, "pairs": []}
    assert encode("dif")["export"]["text"].endswith("input\n00000200: 31 90\n00000201: C0 90\n00000300: 00 CC\n")
    text = encode("x64dbg", image_base=hex(IMAGE_BASE), module_name="tiny.exe")["export"]["text"]
    assert text == ">tiny.exe\n0000000000001000:31->90\n0000000000001001:C0->90\n0000000000001100:00->CC\n"
    document = json.loads(encode("json")["export"]["text"])
    assert [(entry["id"], entry["group"], entry["note"]) for entry in document["patches"]] == [
        ("patch-1", "g", ""), ("patch-2", "", "pad")]
    assert encode("ips32")["export"]["format"] == "ips32"


def test_encode_patches_skips_what_a_format_cannot_hold(reg):
    patches = [{"file_offset": 1, "patched_hex": "90"}, {"address": 16, "patched_hex": "90", "original_hex": "00"},
               {"file_offset": 3, "patched_hex": "90", "enabled": False}]
    result = reg.dispatch("patch-ledger.encode_patches", {"patches": patches, "target_format": "dif"})
    data = ok(result)
    assert data["skipped"] == {"disabled": 1, "no_file_offset": 1, "no_address": 0, "no_original": 1}
    assert any("3 of 3 patch(es) were left out" in item for item in result["warnings"])
    data = ok(reg.dispatch("patch-ledger.encode_patches",
                           {"patches": patches, "target_format": "x64dbg", "image_base": 0}))
    assert data["skipped"] == {"disabled": 1, "no_file_offset": 0, "no_address": 1, "no_original": 0}
    assert data["export"]["patches"] == 1


def test_encode_patches_overlaps_are_layered(reg):
    patches = [{"file_offset": 0x10, "patched_hex": "aaaa"}, {"file_offset": 0x11, "patched_hex": "bb"}]
    result = reg.dispatch("patch-ledger.encode_patches", {"patches": patches, "target_format": "ips"})
    data = ok(result)
    assert data["conflicts"]["total"] == 1
    assert data["export"]["preview"]["hex"] == ips(ips_record(0x10, b"\xaa\xbb")).hex()


def test_encode_patches_input_errors(reg):
    def fails(patches, target="ips", **extra):
        return error(reg.dispatch("patch-ledger.encode_patches",
                                  dict(patches=patches, target_format=target, **extra)), "invalid_input")

    assert "needs an address or a file_offset" in fails([{"patched_hex": "90"}])
    assert "original has 1 bytes but patched has 2" in fails([{"file_offset": 0, "patched_hex": "9090",
                                                               "original_hex": "00"}])
    assert "past the end of the address space" in fails([{"address": "0xffffffffffffffff", "patched_hex": "9090"}])
    assert "pass image_base" in fails(PATCHES, "x64dbg")
    assert "lies below the image base" in fails(PATCHES, "x64dbg", image_base="0x150000000")
    assert "use IPS32" in fails([{"file_offset": 0x1000000, "patched_hex": "90"}])
    fails([{"file_offset": 0, "patched_hex": ""}])  # schema: at least one byte
    fails([{"file_offset": 0, "patched_hex": "9"}])  # schema: two digits per byte
    fails([])
    fails([{"file_offset": 0, "patched_hex": "90", "address": "-1"}])


def test_encode_patches_clips_long_text(reg, monkeypatch):
    monkeypatch.setattr(patch_ledger, "MAX_EXPORT_TEXT", 40)
    result = reg.dispatch("patch-ledger.encode_patches", {"patches": PATCHES, "target_format": "json"})
    export = ok(result)["export"]
    assert len(export["text"]) == 40 and export["text_truncated"] is True and export["size"] > 40
    assert result["meta"]["truncated"] is True


def test_encode_patches_cancellation_maps_to_timeout(reg):
    import time

    result = reg.dispatch("patch-ledger.encode_patches", {"patches": PATCHES, "target_format": "ips"},
                          deadline=time.monotonic() - 1)
    assert result["error"]["code"] == "timeout"


# ---------------------------------------------------------------------------
# hardening: quadratic inputs, cancellable loops, JSON-safe paging
# ---------------------------------------------------------------------------

def stacked(count: int, **fields) -> bytes:
    """A ledger of ``count`` patches stacked on file offset 0x200 (every pair overlaps)."""
    entry = dict({"addr": None, "file_offset": 0x200, "original": "31", "patched": "90"}, **fields)
    return ledger(*(dict(entry, id=f"p{index}") for index in range(count)))


def test_conflicts_above_the_pair_cap_are_counted_not_enumerated(reg, files, monkeypatch):
    plugin_core = plugins.import_core(PLUGIN, patch_ledger.PACKAGE)
    monkeypatch.setattr(plugin_core, "detect_conflicts", lambda patches: pytest.fail("core enumeration was run"))
    monkeypatch.setattr(patch_ledger, "MAX_CONFLICT_PAIRS", 5)
    monkeypatch.setattr(patch_ledger, "MAX_CONFLICTS_LISTED", 4)
    result = reg.dispatch("patch-ledger.parse_patch_file", {"path": files("s.json", stacked(5))})
    conflicts = ok(result)["conflicts"]
    assert conflicts["total"] == 10 and conflicts["exact"] is True  # one location space: the count is exact
    assert conflicts["pairs"] == [{"first": 0, "second": 1}, {"first": 0, "second": 2}, {"first": 0, "second": 3},
                                  {"first": 0, "second": 4}]
    assert result["meta"]["truncated"] is True and any("sample of 4" in item for item in result["warnings"])

    both = files("b.json", stacked(5, addr=0x140001000))  # every pair overlaps by address and by file offset
    result = reg.dispatch("patch-ledger.parse_patch_file", {"path": both})
    conflicts = ok(result)["conflicts"]
    assert conflicts["total"] == 10 and conflicts["exact"] is False
    assert any("at least 10 pair(s)" in item for item in result["warnings"])
    assert any("total is a lower bound" in item for item in result["warnings"])


def test_counted_overlaps_match_the_core(reg):
    plugin_core = plugins.import_core(PLUGIN, patch_ledger.PACKAGE)
    patches = [plugin_core.Patch(plugin_core.UNMAPPED, offset, b"", b"\x90" * size)
               for offset, size in ((0, 4), (2, 1), (3, 3), (6, 1), (6, 2), (10, 1), (0, 20))]
    spans = patch_ledger._spans(plugin_core, patches, "file_offset")
    expected = {(patches.index(first), patches.index(second))
                for first, second in plugin_core.detect_conflicts(patches)}
    assert patch_ledger._count_overlaps(spans) == len(expected) == 9
    assert set(patch_ledger._sample_overlaps(spans, 1000)) == expected
    assert len(patch_ledger._sample_overlaps(spans, 3)) == 3
    assert patch_ledger._spans(plugin_core, patches, "addr") == []


def test_layering_refuses_oversized_overlap_clusters(reg, files, monkeypatch):
    monkeypatch.setattr(patch_ledger, "MAX_OVERLAP_CLUSTER", 2)
    path = files("s.json", stacked(3))
    result = reg.dispatch("patch-ledger.verify_patches", {"path": TINY_PE, "patch_path": path})
    assert "3 patches overlap one another" in error(result, "limit_exceeded")
    assert result["error"]["details"] == {"max_stacked_patches": 2, "stacked_patches": 3}
    error(reg.dispatch("patch-ledger.convert_patch_file", {"path": path, "target_format": "dif"}), "limit_exceeded")
    error(reg.dispatch("patch-ledger.encode_patches",
                       {"patches": [{"file_offset": 1, "patched_hex": "90", "original_hex": "00"}] * 3,
                        "target_format": "x64dbg", "image_base": 0}), "limit_exceeded")
    # no layering needed: parsing, JSON and IPS output still work
    assert ok(reg.dispatch("patch-ledger.parse_patch_file", {"path": path}))["conflicts"]["total"] == 3
    assert ok(reg.dispatch("patch-ledger.convert_patch_file", {"path": path, "target_format": "json"}))
    assert ok(reg.dispatch("patch-ledger.convert_patch_file", {"path": path, "target_format": "ips"}))


def test_layering_in_batches_gives_the_same_result(reg, files, monkeypatch):
    content = ledger(
        {"id": "low", "addr": None, "file_offset": 0x200, "original": "31c0", "patched": "9090"},
        {"id": "top", "addr": None, "file_offset": 0x201, "original": "90", "patched": "cc", "enabled": False},
        {"id": "pad", "addr": None, "file_offset": 0x300, "original": "00", "patched": "cc"},
        {"id": "far", "addr": None, "file_offset": 0x2000, "original": "00", "patched": "cc"},
        {"id": "rva", "addr": 0x1100, "file_offset": None, "original": "00", "patched": "cc"},
    )
    stacked_bin = bytearray(ORIGINAL)
    stacked_bin[0x200:0x202] = b"\x90\xcc"
    verify = {"path": files("s.bin", bytes(stacked_bin)), "patch_path": files("l.json", content)}
    convert = {"path": verify["patch_path"], "target_format": "dif", "include_disabled": True}
    whole = ok(reg.dispatch("patch-ledger.verify_patches", verify)), ok(reg.dispatch(
        "patch-ledger.convert_patch_file", convert))
    monkeypatch.setattr(patch_ledger, "LAYER_BATCH_WORK", 1)  # every overlap cluster in its own PatchManager
    batched = ok(reg.dispatch("patch-ledger.verify_patches", verify)), ok(reg.dispatch(
        "patch-ledger.convert_patch_file", convert))
    assert batched == whole
    assert [item["state"] for item in whole[0]["patches"]["items"]] == [
        "applied", "applied", "original", "unreadable", "unreadable"]
    assert whole[1]["export"]["text"].endswith("00000200: 31 90\n00000201: C0 CC\n00000300: 00 CC\n00002000: 00 CC\n")


def test_layer_batches_group_whole_clusters(reg, monkeypatch):
    plugin_core = plugins.import_core(PLUGIN, patch_ledger.PACKAGE)

    def patch(offset, size=1, addr=None):
        return plugin_core.Patch(plugin_core.UNMAPPED if addr is None else addr,
                                 plugin_core.UNMAPPED if offset is None else offset, b"", b"\x90" * size)

    patches = [patch(0, 4), patch(10), patch(3), patch(4), patch(None, 2, addr=0x10), patch(None, addr=0x11)]
    assert patch_ledger._layer_batches(plugin_core, patches) == [[0, 1, 2, 3, 4, 5]]
    monkeypatch.setattr(patch_ledger, "LAYER_BATCH_WORK", 1)
    # touching patches (0..4 and 4) are separate clusters, as in PatchManager._clusters
    assert patch_ledger._layer_batches(plugin_core, patches) == [[0, 2], [1], [3], [4, 5]]
    assert patch_ledger._layer_batches(plugin_core, []) == []
    assert patch_ledger._cluster_work(1) == 1 and patch_ledger._cluster_work(2) == 4 + 4 * 2 * 2


def test_mapping_is_sliced_and_bounded(reg, files, monkeypatch):
    patched = files("patched.bin", patched_pe())
    arguments = {"path": TINY_PE, "patched_path": patched, "segments": [HEADER_SEGMENT, TEXT_SEGMENT]}
    whole = ok(reg.dispatch("patch-ledger.diff", arguments))
    monkeypatch.setattr(patch_ledger, "RESOLVE_BATCH_WORK", 1)  # one patch per core.resolve_from_file call
    assert ok(reg.dispatch("patch-ledger.diff", arguments)) == whole
    monkeypatch.setattr(patch_ledger, "MAX_RESOLVE_WORK", 5)  # 3 patches x 2 segments
    result = reg.dispatch("patch-ledger.diff", arguments)
    assert "pass only the segments that hold the patches" in error(result, "limit_exceeded")
    assert result["error"]["details"] == {"patches": 3, "segments": 2, "max_steps": 5}


def test_mapping_bounds_the_pieces_patches_split_into(reg, files, monkeypatch):
    # 64 one-byte segments at file offsets 0, 2, 4, ... with unrelated addresses: the core cuts a 128-byte
    # patch at file offset 0 into 128 pieces, so 4 such patches become 512 (few patches, many pieces)
    segments = [{"address": hex(0x10000 * index), "file_offset": 2 * index, "size": 1} for index in range(64)]
    content = ledger(*({"id": f"p{index}", "addr": None, "file_offset": 0, "original": "00" * 128,
                        "patched": "90" * 128} for index in range(4)))
    arguments = {"path": files("s.json", content), "target_format": "json", "segments": segments}
    monkeypatch.setattr(patch_ledger, "MAX_RESOLVED_PATCHES", 512)
    assert ok(reg.dispatch("patch-ledger.convert_patch_file", arguments))["patches"] == 512

    plugin_core = plugins.import_core(PLUGIN, patch_ledger.PACKAGE)
    monkeypatch.setattr(plugin_core, "resolve", lambda patches, segments: pytest.fail("the core mapping was run"))
    monkeypatch.setattr(patch_ledger, "MAX_RESOLVED_PATCHES", 511)
    result = reg.dispatch("patch-ledger.convert_patch_file", arguments)
    assert "could split them into 512 pieces" in error(result, "limit_exceeded")
    assert result["error"]["details"] == {"patches": 4, "segments": 64, "pieces": 512, "max_pieces": 511}

    # 4 x 64 patch x segment steps pass the first check; 512 pieces x 65 steps do not
    monkeypatch.setattr(patch_ledger, "MAX_RESOLVED_PATCHES", 512)
    monkeypatch.setattr(patch_ledger, "MAX_RESOLVE_WORK", 1000)
    result = reg.dispatch("patch-ledger.convert_patch_file", arguments)
    assert "piece x segment steps" in error(result, "limit_exceeded")
    assert result["error"]["details"] == {"patches": 4, "segments": 64, "steps": 512 * 65, "max_steps": 1000}


def test_verify_reconciles_in_one_call_as_the_plugin(reg, files, monkeypatch):
    # The plugin's reconcile shares one flag-search budget across all overlap clusters of the call.  The first
    # cluster (0x200) matches no assignment and spends 4 candidates x 4; the second (0x300, both layers undone)
    # needs 4 candidates but only 4 units (1 candidate) are left, so the plugin keeps both flags: drifted.
    plugin_core = plugins.import_core(PLUGIN, patch_ledger.PACKAGE)
    manager = plugins.import_core(PLUGIN, patch_ledger.PACKAGE, "manager")
    monkeypatch.setattr(manager, "_SEARCH_BUDGET", 20)
    monkeypatch.setattr(patch_ledger, "LAYER_BATCH_WORK", 1)  # every overlap cluster in its own batch
    entries = [
        {"id": "a-low", "addr": None, "file_offset": 0x200, "original": "31c0", "patched": "9090"},
        {"id": "a-top", "addr": None, "file_offset": 0x201, "original": "90", "patched": "cc"},
        {"id": "b-low", "addr": None, "file_offset": 0x300, "original": "0000", "patched": "aaaa"},
        {"id": "b-top", "addr": None, "file_offset": 0x301, "original": "aa", "patched": "bb"},
    ]
    binary = bytearray(ORIGINAL)
    binary[0x200:0x202] = b"\x55\x55"
    assert binary[0x300:0x302] == b"\x00\x00"
    data = ok(reg.dispatch("patch-ledger.verify_patches",
                           {"path": files("t.bin", bytes(binary)), "patch_path": files("l.json", ledger(*entries))}))

    patches = [plugin_core.Patch(plugin_core.UNMAPPED, entry["file_offset"], bytes.fromhex(entry["original"]),
                                 bytes.fromhex(entry["patched"]), patch_id=entry["id"]) for entry in entries]

    def read(patch):
        return bytes(binary[patch.file_offset:patch.file_offset + patch.size])

    expected = plugin_core.PatchManager(patches).reconcile(read)
    assert sorted(expected.drifted) == ["a-low", "a-top", "b-low", "b-top"]
    assert [item["state"] for item in data["patches"]["items"]] == ["modified"] * 4
    assert data["counts"] == {"applied": 0, "original": 0, "modified": 4, "unreadable": 0}


def test_long_loops_stop_when_the_call_is_cancelled(reg):
    from bn_orchestrator.errors import CallCancelledError

    plugin_core = plugins.import_core(PLUGIN, patch_ledger.PACKAGE)

    class Cancelled:
        def check(self):
            raise CallCancelledError("cancelled")

    patches = [plugin_core.Patch(plugin_core.UNMAPPED, 0, b"", b"\x90")]
    with pytest.raises(CallCancelledError):
        patch_ledger._resolve(Cancelled(), plugin_core.resolve, patches, [plugin_core.Segment(0, 0, 1)])
    with pytest.raises(CallCancelledError):
        patch_ledger._usable(Cancelled(), plugin_core, patches, "dif", True)
    with pytest.raises(CallCancelledError):
        patch_ledger._fill_originals(plugin_core, patches, b"\x00", Cancelled())


def test_offsets_beyond_json_safe_integers_are_refused(reg, files):
    path = files("p.ips", ips(ips_record(1, b"\x90")))
    result = reg.dispatch("patch-ledger.parse_patch_file", {"path": path, "offset": 2 ** 53})
    assert error(result, "invalid_input") and result["error"]["details"]["path"] == "$.offset"
    page = ok(reg.dispatch("patch-ledger.parse_patch_file", {"path": path, "offset": 2 ** 53 - 1}))["patches"]
    assert page["items"] == [] and page["offset"] == 2 ** 53 - 1


def test_format_is_recognised_after_leading_white_space(reg, files):
    document = b'{"format": "patch-ledger", "version": 1, "patches": []}'
    data = ok(reg.dispatch("patch-ledger.parse_patch_file", {"path": files("w.json", b"\r\n" * 100 + document)}))
    assert data["source"]["format"] == "json" and data["source"]["detected"] is True
    padded = files("far.json", b" " * (2 * patch_ledger.SNIFF_WHITESPACE) + document)
    error(reg.dispatch("patch-ledger.parse_patch_file", {"path": padded}), "unsupported_binary")
    assert ok(reg.dispatch("patch-ledger.parse_patch_file", {"path": padded, "format": "json"}))


# ---------------------------------------------------------------------------
# real system binaries (BN_ORCH_REAL_BINARIES=1; never on CI)
# ---------------------------------------------------------------------------

def _pe_segments(data: bytes):
    """Headers and sections of a PE as file-backed segments (test-side helper, as Binary Ninja maps them)."""
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    sections, optional_size = struct.unpack_from("<H", data, pe + 6)[0], struct.unpack_from("<H", data, pe + 20)[0]
    optional = pe + 24
    magic = struct.unpack_from("<H", data, optional)[0]
    image_base = struct.unpack_from("<Q", data, optional + 24)[0] if magic == 0x20B else struct.unpack_from(
        "<I", data, optional + 28)[0]
    headers = struct.unpack_from("<I", data, optional + 60)[0]
    segments = [{"address": hex(image_base), "file_offset": 0, "size": headers}]
    for index in range(sections):
        entry = optional + optional_size + 40 * index
        virtual_size, rva, raw_size, raw = struct.unpack_from("<IIII", data, entry + 8)
        size = min(raw_size, virtual_size or raw_size)
        if size:
            segments.append({"address": hex(image_base + rva), "file_offset": raw, "size": size})
    return image_base, segments


@requires_real_binaries
@pytest.mark.real_binaries
@pytest.mark.skipif(sys.platform != "win32", reason="uses notepad.exe")
def test_real_notepad_round_trip(reg, tmp_path, files):
    source = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "notepad.exe")
    if not os.path.isfile(source):
        pytest.skip("notepad.exe not found")
    original = str(tmp_path / "notepad.exe")
    shutil.copyfile(source, original)
    with open(original, "rb") as handle:
        data = handle.read()
    image_base, segments = _pe_segments(data)
    text = next(item for item in segments[1:])
    start = text["file_offset"] + 0x40
    changed = bytearray(data)
    changed[start:start + 4] = bytes(byte ^ 0xFF for byte in data[start:start + 4])
    patched = files("notepad_patched.exe", bytes(changed))

    # notepad.exe is a PE image, not a patch file
    assert "not a patch file" in error(reg.dispatch("patch-ledger.parse_patch_file", {"path": original}),
                                       "unsupported_binary")
    assert ok(reg.dispatch("patch-ledger.diff", {"path": original, "patched_path": original}))["identical"] is True

    arguments = {"path": original, "patched_path": patched, "segments": segments, "target_format": "x64dbg",
                 "image_base": hex(image_base)}
    data_out = ok(reg.dispatch("patch-ledger.diff", arguments))
    item = data_out["patches"]["items"][0]
    assert data_out["summary"]["patches"] == 1 and item["file_offset"] == start and item["size"] == 4
    assert item["address"] == hex(int(text["address"], 16) + 0x40)
    script = files("notepad.1337", data_out["export"]["text"])
    assert data_out["export"]["text"].startswith(">notepad.exe\n")

    verify = {"patch_path": script, "segments": segments, "image_base": hex(image_base)}
    assert ok(reg.dispatch("patch-ledger.verify_patches", dict(verify, path=patched)))["fully_applied"] is True
    counts = ok(reg.dispatch("patch-ledger.verify_patches", dict(verify, path=original)))["counts"]
    assert counts == {"applied": 0, "original": 1, "modified": 0, "unreadable": 0}

    cmd = os.path.join(os.path.dirname(source), "cmd.exe")
    if os.path.isfile(cmd):
        copy = str(tmp_path / "cmd.exe")
        shutil.copyfile(cmd, copy)
        error(reg.dispatch("patch-ledger.diff", {"path": original, "patched_path": copy}), "invalid_input")


@requires_real_binaries
@pytest.mark.real_binaries
@pytest.mark.skipif(sys.platform != "win32", reason="uses System32 binaries")
@pytest.mark.parametrize("name", ["notepad.exe", "cmd.exe"])
def test_real_diff_matches_the_plugin_scan(reg, tmp_path, files, name):
    """diff == what bn_adapter.scan_view computes (diff_bytes per 4 MiB, coalesce, resolve_from_file), and the
    DIF / x64dbg exports == fmt.dumps of those patches, on a real PE patched in every section."""
    source = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", name)
    if not os.path.isfile(source):
        pytest.skip(f"{name} not found")
    original = str(tmp_path / name)
    shutil.copyfile(source, original)
    with open(original, "rb") as handle:
        data = handle.read()
    image_base, segments = _pe_segments(data)
    changed = bytearray(data)
    for segment in segments:  # three runs per segment, one of them two bytes long
        start = segment["file_offset"]
        for offset in (start + 0x10, start + 0x11, start + 0x20, segment["file_offset"] + segment["size"] - 1):
            changed[offset] ^= 0xA5
    patched = files("patched_" + name, bytes(changed))

    plugin_core = plugins.import_core(PLUGIN, patch_ledger.PACKAGE)
    found = []
    for start in range(0, len(data), 4 * 1024 * 1024):  # bn_adapter.SCAN_CHUNK
        end = min(start + 4 * 1024 * 1024, len(data))
        found += plugin_core.diff_bytes(data[start:end], bytes(changed[start:end]), plugin_core.UNMAPPED,
                                        base_offset=start)
    core_segments = [plugin_core.Segment(int(item["address"], 16), item["file_offset"], item["size"])
                     for item in segments]
    expected = plugin_core.resolve_from_file(plugin_core.coalesce(found), core_segments)
    assert len(expected) == 3 * len(segments)

    arguments = {"path": original, "patched_path": patched, "segments": segments, "limit": 1000}
    result = ok(reg.dispatch("patch-ledger.diff", arguments))
    assert [(item["address"], item["file_offset"], item["original"]["hex"], item["patched"]["hex"])
            for item in result["patches"]["items"]] == [
        (hex(patch.addr), patch.file_offset, patch.original.hex(), patch.patched.hex()) for patch in expected]
    assert result["summary"]["with_address"] == len(expected)  # every change lies inside a mapped section

    dif = ok(reg.dispatch("patch-ledger.diff", dict(arguments, target_format="dif")))["export"]
    assert dif["text"] == plugin_core.get_format("dif").dumps(expected, filename=name).decode()
    x64 = ok(reg.dispatch("patch-ledger.diff", dict(arguments, target_format="x64dbg",
                                                    image_base=hex(image_base))))["export"]
    assert x64["text"] == plugin_core.get_format("x64dbg").dumps(expected, module=name,
                                                                  image_base=image_base).decode()
    script = files(name + ".1337", x64["text"])
    verify = {"patch_path": script, "segments": segments, "image_base": hex(image_base), "limit": 1000}
    counts = ok(reg.dispatch("patch-ledger.verify_patches", dict(verify, path=patched)))["counts"]
    assert counts == {"applied": len(expected), "original": 0, "modified": 0, "unreadable": 0}
    counts = ok(reg.dispatch("patch-ledger.verify_patches", dict(verify, path=original)))["counts"]
    assert counts == {"applied": 0, "original": len(expected), "modified": 0, "unreadable": 0}
