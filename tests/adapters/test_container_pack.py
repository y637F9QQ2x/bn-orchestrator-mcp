"""container-pack adapter tests (need a container-pack checkout: see the plugin_registry fixture).

The containers are built in the test from the format specifications (Microsoft Cabinet [MS-CAB], Electron
ASAR), so CI needs no binary fixtures.  Defensive branches that schema-valid real input cannot reach
(cancellation, encrypted headers, several matching formats) use a stand-in for the core's registry module.
Tests that read real system files are gated behind BN_ORCH_REAL_BINARIES.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import struct
import time
import zlib

import pytest
from realbin import requires_real_binaries

from bn_orchestrator import plugins
from bn_orchestrator.adapters import container_pack
from bn_orchestrator.adapters.base import TOOL_NAME_PATTERN, StrictValidator
from bn_orchestrator.config import Config
from bn_orchestrator.manifest import load_fragments

PLUGIN = "container-pack"
IDENTIFY = "container-pack.identify"
LIST = "container-pack.list_entries"
SCAN = "container-pack.scan"
FILLER = b"\xaa" * 300  # contains no container magic


# ---------------------------------------------------------------------------
# in-test container writers
# ---------------------------------------------------------------------------

def cab_image(members, compress=False, block=32768):
    """A one-folder cabinet ([MS-CAB] 2.1-2.4); ``compress`` selects MSZIP, else stored. Checksums are 0 (unset)."""
    stream = b"".join(data for _name, data in members)
    records = []
    offset = 0
    for name, data in members:
        records.append(struct.pack("<IIHHHH", len(data), offset, 0, 0x5B21, 0x6000, 0x20) + name.encode() + b"\0")
        offset += len(data)
    blocks = []
    for start in range(0, max(len(stream), 1), block):
        chunk = stream[start:start + block]
        if compress:
            packer = zlib.compressobj(6, zlib.DEFLATED, -15)
            payload = b"CK" + packer.compress(chunk) + packer.flush()
        else:
            payload = chunk
        blocks.append(struct.pack("<IHH", 0, len(payload), len(chunk)) + payload)
    files_offset = 36 + 8
    files = b"".join(records)
    data_offset = files_offset + len(files)
    body = b"".join(blocks)
    total = data_offset + len(body)
    header = struct.pack("<4sIIIIIBBHHHHH", b"MSCF", 0, total, 0, files_offset, 0, 3, 1, 1, len(members), 0, 0x1234, 0)
    folder = struct.pack("<IHH", data_offset, len(blocks), 1 if compress else 0)
    return header + folder + files + body


def asar_image(tree):
    """An Electron ASAR archive: *tree* maps names to bytes, dicts (folders) or ("link", target)."""
    payload = bytearray()

    def node(value):
        if isinstance(value, dict):
            return {"files": {key: node(child) for key, child in value.items()}}
        if isinstance(value, tuple):
            return {"link": value[1]}
        entry = {"size": len(value), "offset": str(len(payload))}
        payload.extend(value)
        return entry

    raw = json.dumps({"files": {key: node(value) for key, value in tree.items()}}, separators=(",", ":")).encode()
    padded = raw + bytes(-len(raw) % 4)
    pickle = struct.pack("<Ii", 4 + len(padded), len(raw)) + padded
    return struct.pack("<II", 4, len(pickle)) + pickle + bytes(payload)


INNER_CAB = cab_image([("readme.txt", b"hello from the inner cabinet\n")])
ASAR = asar_image({
    "main.js": b"console.log('hi');\n",
    "lib": {"inner.cab": INNER_CAB, "util.js": b"module.exports = 1;\n"},
    "shortcut": ("link", "main.js"),
})


def write(tmp_path, name, content):
    path = tmp_path / name
    path.write_bytes(content)
    return str(path)


def call(plugin_registry, tool, **arguments):
    return plugin_registry(PLUGIN).dispatch(tool, arguments)


# ---------------------------------------------------------------------------
# specs and manifest
# ---------------------------------------------------------------------------

def test_tool_specs_are_valid_and_match_the_manifest():
    names = set()
    for spec in container_pack.TOOLS:
        assert TOOL_NAME_PATTERN.match(spec.name) and spec.name.startswith(PLUGIN + ".") and len(spec.name) <= 40
        assert spec.requirement == "raw_bytes" and spec.bn_sources == ()
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.input_schema["required"] == ["path"] and spec.input_schema["additionalProperties"] is False
        assert "analysis" not in spec.input_schema["properties"]
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) == set(spec.data_schema["properties"])
        names.add(spec.name)
    assert names == {IDENTIFY, LIST, SCAN}
    fragment = {item["plugin_id"]: item for item in load_fragments()}[PLUGIN]
    assert fragment["package"] == container_pack.PACKAGE == plugins.KNOWN_PLUGINS[PLUGIN]
    assert {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]} == {
        (spec.name, spec.requirement, spec.bn_sources) for spec in container_pack.TOOLS
    }
    manifest_path = os.path.join(os.path.dirname(container_pack.__file__), "..", "manifest", "container-pack.json")
    with open(manifest_path, "rb") as handle:
        assert b"\r" not in handle.read()


def test_schemas_reject_bad_arguments(plugin_registry, tmp_path):
    path = write(tmp_path, "a.asar", ASAR)
    bad = [
        (IDENTIFY, {"path": path, "formats": ["zip"]}),
        (IDENTIFY, {"path": path, "formats": []}),
        (IDENTIFY, {"path": path, "file_offset": -1}),
        (LIST, {"path": path, "max_decomp_mib": 0}),
        (LIST, {"path": path, "max_decomp_mib": 4096}),
        (LIST, {"path": path, "limit": 1001}),
        (LIST, {"path": path, "format": "zip"}),
        (LIST, {"path": path, "analysis": {}}),
        (SCAN, {"path": path, "max_results": 65}),
        (SCAN, {}),
    ]
    registry = plugin_registry(PLUGIN)
    for tool, arguments in bad:
        assert registry.dispatch(tool, arguments)["error"]["code"] == "invalid_input", (tool, arguments)


def test_missing_plugin_still_lists_the_tools(registry, tmp_path):
    path = write(tmp_path, "a.asar", ASAR)
    for tool in (IDENTIFY, LIST, SCAN):
        assert registry.get(tool) is not None
        assert registry.dispatch(tool, {"path": path})["error"]["code"] == "plugin_unavailable"


# ---------------------------------------------------------------------------
# identify
# ---------------------------------------------------------------------------

def test_identify_a_cabinet(plugin_registry, tmp_path):
    path = write(tmp_path, "x.cab", cab_image([("a.txt", b"alpha"), ("b.txt", b"beta")]))
    result = call(plugin_registry, IDENTIFY, path=path)
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["detected"] is True and data["format"] == {
        "name": "cab", "title": "Microsoft Cabinet archive", "accepts_password": False}
    rows = {row["property"]: row["value"] for row in data["header"]}
    assert rows["Files"] == "2" and rows["Compression"] == "none"
    assert data["header_error"] is None and data["message"] is None and data["also_matches"] == []
    assert data["formats_tried"] == list(container_pack.FORMAT_NAMES)
    assert result["warnings"] == [] and result["meta"]["truncated"] is False


def test_identify_answers_no_for_garbage(plugin_registry, tmp_path):
    path = write(tmp_path, "noise.bin", bytes(range(256)) * 8)
    result = call(plugin_registry, IDENTIFY, path=path)
    assert result["ok"] is True
    data = result["data"]
    assert data["detected"] is False and data["format"] is None and data["header"] == []
    assert data["message"].startswith("no supported container format detected (tried: UF2 firmware image")
    assert "container-pack.scan" in result["warnings"][0]


def test_identify_an_empty_file(plugin_registry, tmp_path):
    result = call(plugin_registry, IDENTIFY, path=write(tmp_path, "empty.bin", b""))
    assert result["ok"] is True and result["data"]["detected"] is False and result["data"]["size"] == 0
    assert result["warnings"] == ["the file is empty"]


def test_identify_a_truncated_cabinet(plugin_registry, tmp_path):
    path = write(tmp_path, "cut.cab", cab_image([("a.txt", b"alpha" * 50)])[:40])
    result = call(plugin_registry, IDENTIFY, path=path)
    assert result["ok"] is True
    data = result["data"]
    assert data["detected"] is True and data["format"]["name"] == "cab" and data["header"] == []
    assert data["header_error"]
    assert any("truncated or damaged" in item for item in result["warnings"])


def test_identify_at_a_file_offset_and_with_a_format_filter(plugin_registry, tmp_path):
    path = write(tmp_path, "blob.bin", FILLER + INNER_CAB)
    registry = plugin_registry(PLUGIN)
    whole = registry.dispatch(IDENTIFY, {"path": path})
    assert whole["data"]["detected"] is False
    embedded = registry.dispatch(IDENTIFY, {"path": path, "file_offset": len(FILLER)})
    assert embedded["data"]["detected"] is True and embedded["data"]["file_offset"] == len(FILLER)
    assert embedded["data"]["size"] == len(INNER_CAB) and embedded["warnings"] == []
    narrowed = registry.dispatch(IDENTIFY, {"path": path, "file_offset": len(FILLER), "formats": ["asar", "uf2"]})
    assert narrowed["data"]["detected"] is False and narrowed["data"]["formats_tried"] == ["uf2", "asar"]
    message = narrowed["data"]["message"]
    assert "tried: UF2 firmware image, Electron ASAR archive" in message
    assert "only the formats named in 'formats' were tried" in message and "setting" not in message
    outside = registry.dispatch(IDENTIFY, {"path": path, "file_offset": len(FILLER) + len(INNER_CAB)})
    assert outside["error"]["code"] == "invalid_input" and "not inside the file" in outside["error"]["message"]


# ---------------------------------------------------------------------------
# list_entries
# ---------------------------------------------------------------------------

def test_list_the_entries_of_an_asar_archive(plugin_registry, tmp_path):
    path = write(tmp_path, "app.asar", ASAR)
    result = call(plugin_registry, LIST, path=path)
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["format"]["name"] == "asar" and data["file_offset"] == 0 and data["problem"] is None
    assert data["password_required"] is False and data["password_supplied"] is False
    assert data["max_decomp"] == 256 * 1024 * 1024
    summary = data["summary"]
    assert summary["entries"] == 4 and summary["readable"] == 3 and summary["unreadable"] == 1
    assert summary["readable_bytes"] == len(INNER_CAB) + 19 + 20
    entries = {item["name"]: item for item in data["entries"]["items"]}
    main = entries["main.js"]
    assert main["size"] == 19 and main["sha256"] == hashlib.sha256(b"console.log('hi');\n").hexdigest()
    assert main["file_offset"] == ASAR.find(b"console.log") and main["status"] == "ok"
    assert main["preview"] == {"hex": b"console.log('hi');\n".hex(), "size": 19, "truncated": False}
    assert main["nested_format"] is None and main["error"] is None and main["declared_size"] is None
    inner = entries["lib/inner.cab"]
    assert inner["nested_format"] == {"name": "cab", "title": "Microsoft Cabinet archive"}
    assert inner["preview"]["truncated"] is True and len(inner["preview"]["hex"]) == 64
    link = entries["shortcut"]
    assert link["size"] is None and link["sha256"] is None and link["preview"] is None and link["error"]
    assert link["status"].startswith("not readable: ")
    assert any("1 entries cannot be read" in item for item in result["warnings"])
    assert result["meta"]["truncated"] is False


def test_list_entries_pages(plugin_registry, tmp_path):
    path = write(tmp_path, "app.asar", ASAR)
    result = call(plugin_registry, LIST, path=path, offset=1, limit=2)
    page = result["data"]["entries"]
    assert [item["index"] for item in page["items"]] == [1, 2]
    assert page["total"] == 4 and page["returned"] == 2 and page["next_offset"] == 3
    assert result["meta"]["truncated"] is True


def test_list_a_compressed_cabinet_with_times(plugin_registry, tmp_path):
    content = b"The quick brown fox jumps over the lazy dog. " * 100
    path = write(tmp_path, "z.cab", cab_image([("docs/fox.txt", content)], compress=True))
    result = call(plugin_registry, LIST, path=path)
    assert result["ok"] is True, result["error"]
    item = result["data"]["entries"]["items"][0]
    assert item["name"] == "docs/fox.txt" and item["size"] == len(content)
    assert item["sha256"] == hashlib.sha256(content).hexdigest()
    assert item["file_offset"] is None  # compressed: not stored contiguously in the file
    assert result["data"]["summary"]["decompressed_bytes"] >= len(content)
    # CAB date 0x5B21 / time 0x6000 = 2025-09-01 12:00:00, which the core reads as local time
    noon_utc = 1756728000
    assert abs(item["mtime"] - noon_utc) <= 14 * 3600
    assert re.fullmatch(r"2025-0[89]-[0-9]{2} [0-9]{2}:00:00 UTC", item["mtime_utc"])


def test_list_an_embedded_container(plugin_registry, tmp_path):
    path = write(tmp_path, "blob.bin", FILLER + ASAR + FILLER)
    registry = plugin_registry(PLUGIN)
    assert registry.dispatch(LIST, {"path": path})["error"]["code"] == "unsupported_binary"
    result = registry.dispatch(LIST, {"path": path, "file_offset": len(FILLER)})
    assert result["ok"] is True, result["error"]
    main = {item["name"]: item for item in result["data"]["entries"]["items"]}["main.js"]
    assert main["file_offset"] == len(FILLER) + ASAR.find(b"console.log")  # absolute offsets in the file
    beyond = registry.dispatch(LIST, {"path": path, "file_offset": 10 ** 9})
    assert beyond["error"]["code"] == "invalid_input"


def test_list_entries_refuses_non_containers(plugin_registry, tmp_path):
    registry = plugin_registry(PLUGIN)
    for name, content in (("noise.bin", bytes(range(255, -1, -1)) * 16), ("empty.bin", b""), ("x.elf", b"\x7fELF" + bytes(60))):
        result = registry.dispatch(LIST, {"path": write(tmp_path, name, content)})
        assert result["ok"] is False and result["error"]["code"] == "unsupported_binary", name
        assert "container-pack.scan" in result["error"]["message"]


def test_list_entries_reports_a_damaged_container(plugin_registry, tmp_path):
    path = write(tmp_path, "cut.cab", cab_image([("a.txt", b"alpha" * 50)])[:40])
    result = call(plugin_registry, LIST, path=path)
    assert result["error"]["code"] == "analysis_failed"
    assert "is Microsoft Cabinet archive data, but its entries cannot be listed" in result["error"]["message"]
    assert result["error"]["details"] == {"format": "cab", "file_offset": 0}


def test_list_entries_honours_the_decompression_limit(plugin_registry, tmp_path):
    path = write(tmp_path, "bomb.cab", cab_image([("zeros.bin", bytes(2 * 1024 * 1024))], compress=True))
    registry = plugin_registry(PLUGIN)
    result = registry.dispatch(LIST, {"path": path, "max_decomp_mib": 1})
    assert result["error"]["code"] == "limit_exceeded", result
    assert "max_decomp_mib=1" in result["error"]["message"]
    assert result["error"]["details"]["max_decomp"] == 1024 * 1024
    assert registry.dispatch(LIST, {"path": path, "max_decomp_mib": 3})["ok"] is True


def test_the_decompression_limit_never_exceeds_the_file_size_limit(plugin_registry, tmp_path):
    # a request cannot make one call hold more decompressed data than the operator allows for a file
    path = write(tmp_path, "bomb.cab", cab_image([("zeros.bin", bytes(3 * 1024 * 1024))], compress=True))
    registry = plugin_registry(PLUGIN, max_file_bytes=2 * 1024 * 1024)
    result = registry.dispatch(LIST, {"path": path, "max_decomp_mib": 2048})
    assert result["error"]["code"] == "limit_exceeded", result
    assert result["error"]["details"]["max_decomp"] == 2 * 1024 * 1024
    assert "allows at most 2097152 bytes" in result["error"]["message"]
    assert any(item.startswith("max_decomp_mib=2048 asks for 2147483648 bytes") and "lowered to 2097152 bytes" in item
               for item in result["warnings"])
    small = write(tmp_path, "small.cab", cab_image([("a.txt", b"alpha" * 50)], compress=True))
    listed = registry.dispatch(LIST, {"path": small})  # the default 256 MiB is lowered as well
    assert listed["ok"] is True and listed["data"]["max_decomp"] == 2 * 1024 * 1024


def test_list_entries_format_choice_and_password(plugin_registry, tmp_path):
    path = write(tmp_path, "app.asar", ASAR)
    registry = plugin_registry(PLUGIN)
    chosen = registry.dispatch(LIST, {"path": path, "format": "asar", "password": "secret"})
    assert chosen["ok"] is True and chosen["data"]["password_supplied"] is False
    assert any("takes no password" in item for item in chosen["warnings"])
    wrong = registry.dispatch(LIST, {"path": path, "format": "cab"})
    assert wrong["error"]["code"] == "unsupported_binary"
    assert wrong["error"]["details"]["detected"] == ["asar"]


def test_an_empty_container(plugin_registry, tmp_path):
    result = call(plugin_registry, LIST, path=write(tmp_path, "empty.asar", asar_image({})))
    assert result["ok"] is True and result["data"]["entries"]["total"] == 0
    assert "the Electron ASAR archive holds no entries" in result["warnings"]


# ---------------------------------------------------------------------------
# scan
# ---------------------------------------------------------------------------

def test_scan_finds_embedded_containers(plugin_registry, tmp_path):
    blob = FILLER + INNER_CAB + FILLER + ASAR + FILLER
    result = call(plugin_registry, SCAN, path=write(tmp_path, "firmware.bin", blob))
    assert result["ok"] is True, result["error"]
    hits = [(hit["file_offset"], hit["format"], hit["whole_file"]) for hit in result["data"]["hits"]]
    cab_at = len(FILLER)
    asar_at = cab_at + len(INNER_CAB) + len(FILLER)
    assert (cab_at, "cab", False) in hits and (asar_at, "asar", False) in hits
    assert result["data"]["size"] == len(blob) and result["data"]["max_results"] == 64
    assert result["meta"]["truncated"] is False


def test_scan_whole_file_container_and_limits(plugin_registry, tmp_path):
    registry = plugin_registry(PLUGIN)
    path = write(tmp_path, "x.cab", INNER_CAB)
    result = registry.dispatch(SCAN, {"path": path})
    assert result["data"]["hits"] == [
        {"file_offset": 0, "format": "cab", "title": "Microsoft Cabinet archive", "whole_file": True}]
    blob = write(tmp_path, "two.bin", FILLER + INNER_CAB + FILLER + ASAR)
    capped = registry.dispatch(SCAN, {"path": blob, "max_results": 1})
    assert len(capped["data"]["hits"]) == 1 and capped["meta"]["truncated"] is True
    assert any("stopped after 1" in item for item in capped["warnings"])
    only_asar = registry.dispatch(SCAN, {"path": blob, "formats": ["asar"]})
    assert [hit["format"] for hit in only_asar["data"]["hits"]] == ["asar"]
    assert only_asar["data"]["formats_tried"] == ["asar"]


def test_scan_reports_nothing_found(plugin_registry, tmp_path):
    registry = plugin_registry(PLUGIN)
    for name, content in (("noise.bin", bytes(range(256)) * 16), ("empty.bin", b"")):
        result = registry.dispatch(SCAN, {"path": write(tmp_path, name, content)})
        assert result["ok"] is True and result["data"]["hits"] == [], name
        assert result["warnings"] == ["no embedded container of the tried formats was found"]


# ---------------------------------------------------------------------------
# helpers and defensive branches (stand-in core)
# ---------------------------------------------------------------------------

def test_unix_time_and_text_helpers():
    assert container_pack._unix_time(None) == (None, None)
    assert container_pack._unix_time(True) == (None, None)
    assert container_pack._unix_time(float("nan")) == (None, None)
    assert container_pack._unix_time(2.0 ** 60) == (None, None)
    assert container_pack._unix_time(10 ** 15) == (10 ** 15, None)  # beyond year 9999
    assert container_pack._unix_time(86400.75) == (86400, "1970-01-02 00:00:00 UTC")
    assert container_pack._unix_time(-1) == (-1, "1969-12-31 23:59:59 UTC")
    assert container_pack._text("a\udc80b") == "a\\udc80b"
    long = container_pack._text("x" * 5000)
    assert len(long) == container_pack.MAX_TEXT and long.endswith("...")


class StandIn:
    """The real registry module with some attributes replaced."""

    def __init__(self, real, **overrides):
        self._real = real
        self.__dict__.update(overrides)

    def __getattr__(self, name):
        return getattr(self._real, name)


def stand_in(monkeypatch, **overrides):
    """Route ``import_core(..., "registry")`` to a stand-in; return the real (registry, limits, errors, model)."""
    real_import = plugins.import_core
    real = {name: real_import(PLUGIN, container_pack.PACKAGE, name) for name in ("registry", "limits", "errors", "model")}
    fake = StandIn(real["registry"], **overrides)

    def import_core(plugin_id, pkg, module=""):
        return fake if module == "registry" else real_import(plugin_id, pkg, module)

    monkeypatch.setattr(plugins, "import_core", import_core)
    return real["registry"], real["limits"], real["errors"], real["model"]


def fake_format(registry, name="cab", info=None, accepts_password=False):
    real = registry.get(name)
    return registry.Format(real.name, real.title, real.detect, real.extract, info or real.info, accepts_password)


def test_identify_with_several_matches_and_an_encrypted_header(plugin_registry, tmp_path, monkeypatch):
    built = plugin_registry(PLUGIN)
    path = write(tmp_path, "x.cab", INNER_CAB)
    seen = {}
    registry, _limits, errors, _model = stand_in(monkeypatch)

    def locked(data, password=None):
        seen["password"] = password
        raise errors.PasswordRequired("the header is encrypted")

    seven = fake_format(registry, "7z", info=locked, accepts_password=True)
    monkeypatch.setattr(plugins.import_core(PLUGIN, "container_pack", "registry"), "detect",
                        lambda data, enabled=None: [seven, registry.get("cab")], raising=False)
    result = built.dispatch(IDENTIFY, {"path": path, "password": "pw"})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["format"]["name"] == "7z" and data["format"]["accepts_password"] is True
    assert data["also_matches"] == [{"name": "cab", "title": "Microsoft Cabinet archive"}]
    assert data["header_error"] == "the header is encrypted" and seen["password"] == "pw"
    assert any("pass the archive's password" in item for item in result["warnings"])
    assert any("several formats match" in item for item in result["warnings"])
    listed = built.dispatch(LIST, {"path": path, "format": "cab"})
    assert listed["ok"] is True and listed["data"]["format"]["name"] == "cab"
    assert listed["data"]["also_matches"] == [{"name": "7z", "title": "7-Zip archive"}]
    assert any("also matches 7z; pass 'format'" in item for item in listed["warnings"])


def test_identify_caps_header_rows(plugin_registry, tmp_path, monkeypatch):
    built = plugin_registry(PLUGIN)
    registry, _limits, _errors, _model = stand_in(monkeypatch)
    many = fake_format(registry, info=lambda data: [(f"row {i}", str(i)) for i in range(300)])
    monkeypatch.setattr(plugins.import_core(PLUGIN, "container_pack", "registry"), "detect",
                        lambda data, enabled=None: [many], raising=False)
    result = built.dispatch(IDENTIFY, {"path": write(tmp_path, "x.cab", INNER_CAB)})
    assert len(result["data"]["header"]) == container_pack.MAX_HEADER_ROWS and result["meta"]["truncated"] is True


def test_formats_the_core_does_not_know(plugin_registry, tmp_path, monkeypatch):
    built = plugin_registry(PLUGIN)
    stand_in(monkeypatch, names=lambda: ("cab", "asar"))
    path = write(tmp_path, "x.cab", INNER_CAB)
    for tool in (IDENTIFY, LIST, SCAN):
        result = built.dispatch(tool, {"path": path, "formats": ["cab", "uf2"]})
        assert result["error"]["code"] == "invalid_input", tool
        assert "does not support the format(s) uf2" in result["error"]["message"]


def entries_analysis(registry, model, fmt, entries, **fields):
    return registry.Analysis(fmt, tuple(entries), (("Version", "1"),), **fields)


def test_list_entries_encrypted_archives(plugin_registry, tmp_path, monkeypatch):
    built = plugin_registry(PLUGIN)
    path = write(tmp_path, "x.cab", INNER_CAB)
    registry, _limits, _errors, model = stand_in(monkeypatch)
    seven = fake_format(registry, "7z", accepts_password=True)
    calls = []

    def whole(data, fmt, max_decomp, enabled, *, password=None, tolerant=False, base=0):
        calls.append(password)
        return registry.Analysis(fmt, (), (), problem="wrong password", password_required=True)

    target = plugins.import_core(PLUGIN, "container_pack", "registry")
    monkeypatch.setattr(target, "detect", lambda data, enabled=None: [seven], raising=False)
    monkeypatch.setattr(target, "analyze", whole, raising=False)
    result = built.dispatch(LIST, {"path": path, "password": "guess"})
    assert result["ok"] is True and calls == ["guess"]
    assert result["data"]["password_required"] is True and result["data"]["password_supplied"] is True
    assert result["data"]["problem"] == "wrong password" and result["meta"]["truncated"] is True
    assert any("the password did not decrypt it" in item for item in result["warnings"])
    result = built.dispatch(LIST, {"path": path})
    assert any("pass its password" in item for item in result["warnings"])

    members = [
        model.Entry("secret.txt", b"", error="encrypted", needs_password=True, declared_size=12),
        model.Entry("bin/tool", b"\x7fELF", offset=64, mtime=0.5, mode=0o755, note="executable"),
        model.Entry("broken", b"", error="CRC mismatch"),
    ]
    monkeypatch.setattr(target, "analyze", lambda data, fmt, *a, **k: entries_analysis(registry, model, fmt, members),
                        raising=False)
    result = built.dispatch(LIST, {"path": path})
    assert result["ok"] is True, result["error"]
    items = result["data"]["entries"]["items"]
    assert items[0]["needs_password"] is True and items[0]["declared_size"] == 12 and items[0]["size"] is None
    assert items[1]["mode"] == "0o755" and items[1]["mtime"] == 0 and items[1]["note"] == "executable"
    assert items[1]["mtime_utc"] == "1970-01-01 00:00:00 UTC" and items[1]["status"] == "executable"
    assert items[2]["mode"] is None and items[2]["mtime"] is None
    assert result["data"]["summary"]["needing_password"] == 1 and result["data"]["summary"]["unreadable"] == 2
    assert any("1 entries are encrypted; pass the archive's password" in item for item in result["warnings"])
    assert any("1 entries cannot be read" in item for item in result["warnings"])
    result = built.dispatch(LIST, {"path": path, "password": "x"})
    assert any("the password did not decrypt them" in item for item in result["warnings"])


def test_limit_without_a_known_size(plugin_registry, tmp_path, monkeypatch):
    built = plugin_registry(PLUGIN)
    registry, _limits, _errors, _model = stand_in(monkeypatch)
    target = plugins.import_core(PLUGIN, "container_pack", "registry")
    monkeypatch.setattr(target, "analyze", lambda data, fmt, *a, **k: registry.Analysis(
        fmt, (), (), problem="too many entries", limit_hit=True), raising=False)
    result = built.dispatch(LIST, {"path": write(tmp_path, "x.cab", INNER_CAB)})
    assert result["error"]["code"] == "limit_exceeded" and "it needs more" in result["error"]["message"]
    assert result["error"]["details"] == {"max_decomp": 256 * 1024 * 1024, "needed": None}


def test_core_cancellation_becomes_a_timeout(plugin_registry, tmp_path, monkeypatch):
    built = plugin_registry(PLUGIN)
    path = write(tmp_path, "x.cab", INNER_CAB)
    registry, limits, _errors, _model = stand_in(monkeypatch)

    def spin(*args, **kwargs):
        while True:
            limits.check_cancelled()  # the adapter installed ctx.should_stop as the core's cancellation check
            time.sleep(0.01)

    slow = fake_format(registry, info=spin)
    target = plugins.import_core(PLUGIN, "container_pack", "registry")
    monkeypatch.setattr(target, "detect", lambda data, enabled=None: [slow], raising=False)
    monkeypatch.setattr(target, "analyze", spin, raising=False)
    monkeypatch.setattr(target, "scan", lambda *a, **k: time.sleep(0.3) or [], raising=False)
    for tool in (IDENTIFY, LIST, SCAN):
        result = built.dispatch(tool, {"path": path}, deadline=time.monotonic() + 0.2)
        assert result["error"]["code"] == "timeout", (tool, result)


def test_an_unrequested_core_cancellation_is_a_defect(plugin_registry, tmp_path, monkeypatch):
    built = plugin_registry(PLUGIN)
    path = write(tmp_path, "x.cab", INNER_CAB)
    registry, _limits, errors, _model = stand_in(monkeypatch)

    def cancelled(*args, **kwargs):
        raise errors.Cancelled("cancelled")

    target = plugins.import_core(PLUGIN, "container_pack", "registry")
    monkeypatch.setattr(target, "detect", lambda data, enabled=None: [fake_format(registry, info=cancelled)],
                        raising=False)
    monkeypatch.setattr(target, "analyze", cancelled, raising=False)
    for tool in (IDENTIFY, LIST):
        assert built.dispatch(tool, {"path": path})["error"]["code"] == "internal_error", tool


def test_identify_decodes_a_header_within_the_file_size_limit(plugin_registry, tmp_path, monkeypatch):
    # a format whose header the core decodes (a compressed 7-Zip header) gets the server's file size limit
    # as its decompression limit, not the core's own 256 MiB default
    small_registry = plugin_registry(PLUGIN, max_file_bytes=2 * 1024 * 1024)
    default_registry = plugin_registry(PLUGIN)
    path = write(tmp_path, "x.cab", INNER_CAB)
    registry, _limits, _errors, _model = stand_in(monkeypatch)
    seen = []

    def header(data, max_decomp=None, *, password=None):
        seen.append(max_decomp)
        return [("Format version", "0.4")]

    real = registry.get("7z")
    decoding = registry.Format(real.name, real.title, real.detect, real.extract, header, True, True)
    monkeypatch.setattr(plugins.import_core(PLUGIN, "container_pack", "registry"), "detect",
                        lambda data, enabled=None: [decoding], raising=False)
    small = small_registry.dispatch(IDENTIFY, {"path": path})
    assert small["ok"] is True, small["error"]
    assert small["data"]["header"] == [{"property": "Format version", "value": "0.4"}]
    default = default_registry.dispatch(IDENTIFY, {"path": path})
    assert default["ok"] is True, default["error"]
    assert seen == [2 * 1024 * 1024, min(256 * 1024 * 1024, Config().max_file_bytes)]


def test_scan_and_nested_detection_stop_at_the_deadline(plugin_registry, tmp_path, monkeypatch):
    # the core polls its cancellation check inside scan and nested; the adapter must install ctx.should_stop
    # there, so a call past its deadline stops the work instead of running it to the end
    built = plugin_registry(PLUGIN)
    path = write(tmp_path, "app.asar", ASAR)
    _registry, limits, _errors, _model = stand_in(monkeypatch)
    stopped = []

    def poll(*args, **kwargs):
        end = time.monotonic() + 3.0
        try:
            while time.monotonic() < end:
                limits.check_cancelled()
                time.sleep(0.01)
        except BaseException:
            stopped.append(True)
            raise
        stopped.append(False)
        return []

    target = plugins.import_core(PLUGIN, "container_pack", "registry")
    monkeypatch.setattr(target, "scan", poll, raising=False)
    monkeypatch.setattr(target, "nested", poll, raising=False)
    for tool in (SCAN, LIST):
        stopped.clear()
        started = time.monotonic()
        result = built.dispatch(tool, {"path": path}, deadline=time.monotonic() + 0.2)
        assert result["error"]["code"] == "timeout", (tool, result)
        assert stopped == [True] and time.monotonic() - started < 2.5, tool


# ---------------------------------------------------------------------------
# real files (opt-in: BN_ORCH_REAL_BINARIES=1)
# ---------------------------------------------------------------------------

SYSTEM32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
REAL_NON_CONTAINERS = [os.path.join(SYSTEM32, name) for name in ("notepad.exe", "cmd.exe")]
REAL_CABINETS = [os.path.join(SYSTEM32, "SecureBootUpdates", name) for name in ("DBXUpdateLegacy.cab",)]


def real_registry(plugin_registry, path):
    if not os.path.isfile(path):
        pytest.skip(f"{path} does not exist on this machine")
    return plugin_registry(PLUGIN, allowed_roots=(os.path.dirname(path),))


@requires_real_binaries
@pytest.mark.real_binaries
@pytest.mark.parametrize("path", REAL_NON_CONTAINERS)
def test_real_executables_are_not_containers(plugin_registry, path):
    registry = real_registry(plugin_registry, path)
    identify = registry.dispatch(IDENTIFY, {"path": path})
    assert identify["ok"] is True and identify["meta"]["inputs"][0]["format"] == "pe"
    assert identify["data"]["detected"] is False and identify["data"]["size"] > 0
    scan = registry.dispatch(SCAN, {"path": path})
    assert scan["ok"] is True and scan["data"]["hits"] == []
    assert registry.dispatch(LIST, {"path": path})["error"]["code"] == "unsupported_binary"
    core = plugins.import_core(PLUGIN, container_pack.PACKAGE, "registry")
    with open(path, "rb") as handle:
        data = handle.read()
    assert core.detect(data) == [] and core.scan(data) == []  # the core agrees: a PE is no container


@requires_real_binaries
@pytest.mark.real_binaries
@pytest.mark.parametrize("path", REAL_CABINETS)
def test_real_cabinets(plugin_registry, path):
    registry = real_registry(plugin_registry, path)
    identify = registry.dispatch(IDENTIFY, {"path": path})
    assert identify["data"]["format"]["name"] == "cab"
    listed = registry.dispatch(LIST, {"path": path})
    assert listed["ok"] is True and listed["data"]["summary"]["entries"] >= 1
    assert all(item["sha256"] for item in listed["data"]["entries"]["items"])
    assert registry.dispatch(SCAN, {"path": path})["data"]["hits"][0]["file_offset"] == 0
    # the same core calls the plugin's Identify Container command makes give the same members
    core = plugins.import_core(PLUGIN, container_pack.PACKAGE, "registry")
    with open(path, "rb") as handle:
        data = handle.read()
    analysis = core.analyze(data, core.detect(data)[0], 256 * 1024 * 1024, None, tolerant=True)
    assert [(item["name"], item["sha256"]) for item in listed["data"]["entries"]["items"]] == [
        (entry.name, hashlib.sha256(entry.data).hexdigest()) for entry in analysis.entries[:100]]
    assert [(row["property"], row["value"]) for row in identify["data"]["header"]] == list(analysis.info)


# ---------------------------------------------------------------------------
# hostile input (adversarial review)
# ---------------------------------------------------------------------------

def test_hostile_paths_and_arguments_answer_error_envelopes(plugin_registry, tmp_path):
    registry = plugin_registry(PLUGIN, max_file_bytes=4096)
    real = write(tmp_path, "x.cab", INNER_CAB)
    cases = [
        ({"path": str(tmp_path / "missing.cab")}, "file_not_found"),
        ({"path": str(tmp_path)}, "invalid_path"),
        ({"path": write(tmp_path, "big.bin", bytes(8192))}, "limit_exceeded"),
        ({}, "invalid_input"),
        ({"path": 7}, "invalid_input"),
        ({"path": real, "unexpected": True}, "invalid_input"),
        ({"path": real, "formats": ["cab", "cab"]}, "invalid_input"),
    ]
    for tool in (IDENTIFY, LIST, SCAN):
        for arguments, code in cases:
            result = registry.dispatch(tool, arguments)
            assert result["ok"] is False and result["error"]["code"] == code, (tool, arguments, result["error"])
        assert registry.dispatch(tool, ["not", "an", "object"])["error"]["code"] == "invalid_input"


def test_mutated_containers_never_break_the_contract(plugin_registry, tmp_path):
    """Truncated, bit-flipped and random bytes: every call answers a well-formed envelope, never internal_error."""
    import random

    registry = plugin_registry(PLUGIN)
    rng = random.Random(1234)
    seeds = [INNER_CAB, cab_image([("a.txt", b"alpha" * 300)], compress=True), ASAR]
    path = str(tmp_path / "fuzz.bin")
    for round_ in range(60):
        data = bytearray(rng.choice(seeds))
        for _ in range(rng.randint(1, 4)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        if round_ % 3 == 0:
            data = data[: rng.randrange(len(data))]
        if round_ % 10 == 9:
            data = bytearray(rng.randbytes(rng.randint(1, 2048)))
        with open(path, "wb") as handle:
            handle.write(bytes(data))
        for tool in (IDENTIFY, LIST, SCAN):
            result = registry.dispatch(tool, {"path": path})
            assert set(result) >= {"ok", "data", "error", "meta", "warnings"}
            assert result["ok"] or result["error"]["code"] in {"unsupported_binary", "analysis_failed",
                                                               "limit_exceeded"}, (tool, result["error"])
            json.dumps(result)


def test_implausible_declared_sizes_stay_representable(plugin_registry, tmp_path):
    """A hostile header may declare sizes beyond 2**53-1; the call must not become internal_error."""
    raw = json.dumps({"files": {"huge": {"size": 2 ** 62, "unpacked": True}, "ok.txt": {"size": 2, "offset": "0"}}},
                     separators=(",", ":")).encode()
    padded = raw + bytes(-len(raw) % 4)
    pickle = struct.pack("<Ii", 4 + len(padded), len(raw)) + padded
    path = write(tmp_path, "huge.asar", struct.pack("<II", 4, len(pickle)) + pickle + b"hi")
    result = call(plugin_registry, LIST, path=path)
    assert result["ok"] is True, result["error"]
    items = {item["name"]: item for item in result["data"]["entries"]["items"]}
    assert items["huge"]["declared_size"] is None and items["huge"]["error"]
    assert items["ok.txt"]["size"] == 2
    assert any("beyond 2**53-1" in item for item in result["warnings"])


def test_a_limit_needing_more_than_json_can_carry(plugin_registry, tmp_path, monkeypatch):
    built = plugin_registry(PLUGIN)
    registry, _limits, _errors, _model = stand_in(monkeypatch)
    target = plugins.import_core(PLUGIN, "container_pack", "registry")
    monkeypatch.setattr(target, "analyze", lambda data, fmt, *a, **k: registry.Analysis(
        fmt, (), (), problem="declares 16 EiB", limit_hit=True, needed=2 ** 64), raising=False)
    result = built.dispatch(LIST, {"path": write(tmp_path, "x.cab", INNER_CAB)})
    assert result["error"]["code"] == "limit_exceeded", result["error"]
    assert result["error"]["details"]["needed"] is None and "it needs more" in result["error"]["message"]


def test_a_page_of_long_names_is_shortened_not_refused(plugin_registry, tmp_path):
    names = {"\x01" * 1000 + f"{i:04d}": b"x" for i in range(400)}  # each name is ~6 KB of escaped JSON
    path = write(tmp_path, "names.asar", asar_image(names))
    result = call(plugin_registry, LIST, path=path, limit=1000)
    assert result["ok"] is True, result["error"]
    page = result["data"]["entries"]
    assert 1 <= page["returned"] < 400 and page["returned"] == len(page["items"]) and page["total"] == 400
    assert page["truncated"] is True and page["next_offset"] == page["returned"]
    assert result["meta"]["truncated"] is True
    assert any("page was shortened" in item for item in result["warnings"])
    following = call(plugin_registry, LIST, path=path, offset=page["next_offset"], limit=1000)
    assert following["data"]["entries"]["items"][0]["index"] == page["next_offset"]


def test_header_rows_stay_within_the_response_budget(plugin_registry, tmp_path, monkeypatch):
    built = plugin_registry(PLUGIN)
    registry, _limits, _errors, _model = stand_in(monkeypatch)
    wide = fake_format(registry, info=lambda data: [(f"row {i}", "\x02" * 1000) for i in range(200)])
    monkeypatch.setattr(plugins.import_core(PLUGIN, "container_pack", "registry"), "detect",
                        lambda data, enabled=None: [wide], raising=False)
    result = built.dispatch(IDENTIFY, {"path": write(tmp_path, "x.cab", INNER_CAB)})
    assert result["ok"] is True, result["error"]
    assert 1 <= len(result["data"]["header"]) < 200 and result["meta"]["truncated"] is True
    assert any("(response size limit)" in item for item in result["warnings"])


def test_format_outside_the_formats_filter_is_invalid_input(plugin_registry, tmp_path):
    path = write(tmp_path, "app.asar", ASAR)
    result = call(plugin_registry, LIST, path=path, format="asar", formats=["cab"])
    assert result["error"]["code"] == "invalid_input" and "excludes" in result["error"]["message"]
