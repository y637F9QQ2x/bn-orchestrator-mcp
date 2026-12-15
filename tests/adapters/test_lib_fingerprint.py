"""lib-fingerprint adapter tests (need a lib-fingerprint checkout: see ``lf_registry``).

Every input is synthetic and built here: version banners, a Go build information blob, Cargo source paths,
UTF-16 text, signature files and Binary Ninja-shaped symbol data. Only the tests marked with
``realbin.requires_real_binaries`` read system binaries, and only when ``BN_ORCH_REAL_BINARIES=1``.

The registry holds this adapter's tools only (plus nothing else), so these tests do not depend on which
other adapters exist; ``tests/test_manifest.py`` checks discovery and the manifest agreement for all.
"""

from __future__ import annotations

import json
import os
import struct
import sys
import time

import pytest

import realbin
from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REPO_ROOT, REQUIRE_PLUGINS, TINY_PE
from bn_orchestrator import plugins
from bn_orchestrator.adapters import lib_fingerprint as adapter
from bn_orchestrator.adapters.base import StrictValidator, ToolSpec
from bn_orchestrator.config import Config
from bn_orchestrator.registry import Registry

SCAN = "lib-fingerprint.scan"
SYMBOLS = "lib-fingerprint.scan_symbols"
LIST = "lib-fingerprint.list_signatures"

ZLIB_BANNER = b" inflate 1.3.1 Copyright 1995-2024 Mark Adler "
WIDE_BANNER = "deflate 1.2.13 Copyright 1995-2022 Jean-loup Gailly and Mark Adler".encode("utf-16le") + b"\x00\x00"
SERDE_PATH = b"/home/u/.cargo/registry/src/index.crates.io-6f17d22bba15001f/serde-1.0.197/src/de.rs"
MODINFO_START = bytes.fromhex("3077af0c9274080241e1c107e6d618e6")
MODINFO_END = bytes.fromhex("f932433186182072008242104116d8f2")


# ---------------------------------------------------------------------------
# builders
# ---------------------------------------------------------------------------

def uvarint(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def go_buildinfo(go_version: str = "go1.21.5") -> bytes:
    """A Go 1.18+ inline build information blob (header, version, sentinel-framed module text)."""
    modinfo = (
        "path\texample.com/app\n"
        "mod\texample.com/app\t(devel)\t\n"
        "dep\tgithub.com/spf13/cobra\tv1.8.0\th1:abc=\n"
        "build\tGOARCH=amd64\n"
    ).encode()
    framed = MODINFO_START + modinfo + MODINFO_END
    header = b"\xff Go buildinf:" + bytes([8, 2]) + bytes(16)
    version = go_version.encode()
    return header + uvarint(len(version)) + version + uvarint(len(framed)) + framed


def aligned(prefix: bytes, blob: bytes) -> bytes:
    """``prefix`` padded to a multiple of 16, then ``blob`` (Go headers count only when 16-aligned)."""
    return prefix + bytes(-len(prefix) % 16) + blob


def library_blob() -> bytes:
    """zlib banners (ASCII and UTF-16LE), Go build information and a Cargo registry path."""
    head = bytes(64) + ZLIB_BANNER + b"\x00"
    return aligned(head, go_buildinfo()) + b"\x00" + SERDE_PATH + b"\x00" + WIDE_BANNER


def pseudo_random(size: int, seed: int = 12345) -> bytes:
    out = bytearray()
    state = seed
    for _ in range(size):
        state = (state * 1103515245 + 12345) & 0x7FFFFFFF
        out.append((state >> 16) & 0xFF)
    return bytes(out)


def tiny_pe_bytes() -> bytes:
    with open(TINY_PE, "rb") as handle:
        return handle.read()


def custom_signature_file(disable: str = "zlib") -> bytes:
    document = {
        "format": "lib-fingerprint-signatures",
        "format_version": 2,
        "signatures": [
            {
                "name": "AcmeCodec",
                "category": "media",
                "error_strings": ["acme codec: bad frame header", "acme codec: checksum mismatch"],
                "purl": "pkg:generic/acmecodec@{version}",
            },
            {"name": disable, "disabled": True},
        ],
    }
    return json.dumps(document).encode()


def write(tmp_path, name: str, content: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(content)
    return str(path)


# ---------------------------------------------------------------------------
# fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def lf_registry(tmp_path):
    """Factory: a registry of this adapter's tools whose plugin roots hold the lib-fingerprint checkout.

    A missing checkout skips the test, or fails it when BN_ORCH_REQUIRE_PLUGINS is set (CI). File access is
    restricted to the fixtures and the test's temporary directory unless overridden; timing is off.
    """

    def build(**overrides) -> Registry:
        if plugins.PluginManager(PLUGIN_ROOTS).package_dir(adapter.PLUGIN_ID) is None:
            message = "plugin checkout not found: lib-fingerprint (set BN_EXTENSIONS_PATH)"
            if REQUIRE_PLUGINS:
                pytest.fail(message)
            pytest.skip(message)
        settings = dict(extension_paths=PLUGIN_ROOTS, allowed_roots=(FIXTURES_DIR, str(tmp_path)), include_timing=False)
        settings.update(overrides)
        config = Config(**settings)
        plugins.configure(config.extension_paths)
        return Registry(adapter.TOOLS, config)

    return build


@pytest.fixture
def lf(lf_registry):
    return lf_registry()


def names_of(result):
    return [item["name"] for item in result["data"]["matches"]["items"]]


def match_named(result, name):
    return next(item for item in result["data"]["matches"]["items"] if item["name"] == name)


# ---------------------------------------------------------------------------
# tool specifications and manifest
# ---------------------------------------------------------------------------

def test_tool_specs_are_valid():
    specs = {spec.name: spec for spec in adapter.TOOLS}
    assert set(specs) == {SCAN, SYMBOLS, LIST}
    assert specs[SCAN].requirement == "raw_bytes" and specs[SCAN].bn_sources == ()
    assert specs[SYMBOLS].requirement == "bn_analysis" and "bn_functions" in specs[SYMBOLS].bn_sources
    assert specs[LIST].requirement == "none"
    for spec in adapter.TOOLS:
        assert isinstance(spec, ToolSpec) and spec.plugin == adapter.PLUGIN_ID
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.input_schema["additionalProperties"] is False
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) <= set(spec.data_schema["properties"])
        for name, schema in spec.input_schema["properties"].items():
            assert schema["description"].strip(), name
    assert specs[SCAN].input_schema["required"] == ["path"]
    assert specs[SYMBOLS].input_schema["required"] == ["analysis"]
    analysis = specs[SYMBOLS].input_schema["properties"]["analysis"]
    assert analysis["additionalProperties"] is False and set(analysis["properties"]) == {
        "symbols", "version_texts", "version_numbers",
    }
    assert all(field["maxItems"] for field in analysis["properties"].values())


def test_manifest_matches_the_tools():
    path = os.path.join(REPO_ROOT, "bn_orchestrator", "manifest", "lib-fingerprint.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw and raw.endswith(b"\n")
    document = json.loads(raw)
    assert document["plugin_id"] == adapter.PLUGIN_ID and document["package"] == adapter.PACKAGE
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in document["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in adapter.TOOLS}


def test_missing_plugin_still_lists_the_tools(tmp_path):
    registry = Registry(adapter.TOOLS, Config(allowed_roots=(FIXTURES_DIR, str(tmp_path)), include_timing=False))
    assert registry.get(SCAN) is not None
    calls = [
        (SCAN, {"path": TINY_PE}),
        (SYMBOLS, {"analysis": {"symbols": [{"address": "0x1000", "name": "sqlite3_open"}]}}),
        (LIST, {}),
    ]
    for name, arguments in calls:
        result = registry.dispatch(name, arguments)
        assert result["ok"] is False and result["error"]["code"] == "plugin_unavailable", name


# ---------------------------------------------------------------------------
# lib-fingerprint.scan
# ---------------------------------------------------------------------------

def test_scan_finds_libraries_go_modules_and_crates(lf, tmp_path):
    blob = library_blob()
    result = lf.dispatch(SCAN, {"path": write(tmp_path, "blob.bin", blob)})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["address_space"] == "file"
    assert data["file"]["format"] == "raw" and data["file"]["size"] == len(blob)
    assert data["file"]["scanned_bytes"] == len(blob)
    zlib = match_named(result, "zlib")
    assert zlib["version"] == "1.3.1" and set(zlib["versions"]) == {"1.3.1", "1.2.13"}
    assert zlib["category"] == "compression" and 0 < zlib["confidence"] <= 1
    assert zlib["purl"] == "pkg:generic/zlib@1.3.1" and zlib["cpe"].startswith("cpe:2.3:a:zlib:zlib:1.3.1")
    first = zlib["hits"][0]
    assert first["kind"] == "version" and first["address_space"] == "file" and first["address"] is None
    assert first["file_offset"] == blob.index(b"inflate 1.3.1")
    assert any(hit["encoding"] == "utf16le" for hit in zlib["hits"])
    cobra = match_named(result, "github.com/spf13/cobra")
    assert cobra["category"] == "go-module" and cobra["version"] == "v1.8.0"
    assert cobra["purl"] == "pkg:golang/github.com/spf13/cobra@v1.8.0"
    serde = match_named(result, "serde")
    assert serde["category"] == "rust-crate" and serde["version"] == "1.0.197"
    summary = data["summary"]
    assert summary["libraries"] >= 1 and summary["go_modules"] >= 2 and summary["rust_crates"] == 1
    assert summary["matches"] == data["matches"]["total"] == len(data["matches"]["items"])
    assert data["stats"]["bytes_scanned"] == len(blob) and data["stats"]["regions"] == 1
    assert data["stats"]["signatures"] == data["signature_set"]["count"] > 100 and data["stats"]["cancelled"] is False
    assert data["signature_set"]["custom"] == 0 and data["signature_set"]["count"] == data["signature_set"]["builtin"]
    assert data["settings"]["min_confidence"] == 0.3 and data["settings"]["max_scan_mib"] == 512
    assert result["meta"]["bytes_read"] == len(blob) and result["meta"]["truncated"] is False
    assert result["meta"]["inputs"][0]["name"] == "blob.bin"


def test_scan_reports_the_go_toolchain_from_aligned_build_information(lf, tmp_path):
    result = lf.dispatch(SCAN, {"path": write(tmp_path, "go.bin", aligned(bytes(32), go_buildinfo("go1.22.1")))})
    assert result["ok"] is True, result["error"]
    texts = json.dumps(result["data"]["matches"]["items"])
    assert "1.22.1" in texts
    assert "example.com/app" in names_of(result)


def test_scan_finds_a_banner_in_a_pe_overlay(lf, tmp_path):
    image = tiny_pe_bytes() + ZLIB_BANNER + b"\x00"
    result = lf.dispatch(SCAN, {"path": write(tmp_path, "overlay.exe", image)})
    assert result["ok"] is True, result["error"]
    assert result["data"]["file"]["format"] == "pe"
    assert match_named(result, "zlib")["hits"][0]["file_offset"] == len(tiny_pe_bytes()) + 1


def test_scan_of_a_clean_pe_is_an_honest_empty_answer(lf, tiny_pe):
    result = lf.dispatch(SCAN, {"path": tiny_pe})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["summary"] == {"matches": 0, "libraries": 0, "go_modules": 0, "rust_crates": 0, "with_version": 0}
    assert data["matches"]["items"] == [] and data["file"]["format"] == "pe"
    assert any("no statically linked library" in warning for warning in result["warnings"])
    assert result["meta"]["truncated"] is False


def test_scan_of_a_truncated_pe_does_not_fail(lf, tmp_path):
    image = tiny_pe_bytes() + ZLIB_BANNER
    cut = image[: len(tiny_pe_bytes()) + 20]  # cuts the banner in half and leaves the headers incomplete
    for content in (cut, tiny_pe_bytes()[:100]):
        result = lf.dispatch(SCAN, {"path": write(tmp_path, "cut.exe", content)})
        assert result["ok"] is True, result["error"]
        assert "zlib" not in names_of(result)


def test_scan_reports_truncated_go_build_information_as_a_limit(lf, tmp_path):
    blob = go_buildinfo()
    truncated = aligned(bytes(16), blob[:40])  # the header claims an inline blob that is cut off
    result = lf.dispatch(SCAN, {"path": write(tmp_path, "trunc-go.bin", truncated)})
    assert result["ok"] is True, result["error"]
    assert any("could not be decoded" in limit for limit in result["data"]["limits"])
    assert result["meta"]["truncated"] is True
    assert any("results may be incomplete" in warning for warning in result["warnings"])


def test_scan_explains_pre_118_go_pointer_headers(lf, tmp_path):
    header = b"\xff Go buildinf:" + bytes([8, 0]) + struct.pack("<QQ", 0x4A0000, 0x4A0100)
    result = lf.dispatch(SCAN, {"path": write(tmp_path, "old-go.bin", aligned(bytes(16), header + bytes(32)))})
    assert result["ok"] is True, result["error"]
    assert any("pre-1.18 pointer format" in warning for warning in result["warnings"])
    assert any("pre-1.18 pointer format" in note for note in result["data"]["notes"])


def test_scan_of_an_empty_file_is_refused(lf, tmp_path):
    result = lf.dispatch(SCAN, {"path": write(tmp_path, "empty.bin", b"")})
    assert result["ok"] is False and result["data"] is None
    assert result["error"]["code"] == "unsupported_binary" and "empty" in result["error"]["message"]


def test_scan_of_garbage_finds_nothing(lf, tmp_path):
    result = lf.dispatch(SCAN, {"path": write(tmp_path, "noise.bin", pseudo_random(64 * 1024))})
    assert result["ok"] is True, result["error"]
    assert result["data"]["summary"]["matches"] == 0
    assert result["data"]["stats"]["bytes_scanned"] == 64 * 1024


def test_scan_pages_the_matches(lf, tmp_path):
    path = write(tmp_path, "blob.bin", library_blob())
    full = lf.dispatch(SCAN, {"path": path})
    page = lf.dispatch(SCAN, {"path": path, "limit": 1, "offset": 1})
    matches = page["data"]["matches"]
    assert matches["returned"] == 1 and matches["total"] == full["data"]["matches"]["total"] > 2
    assert matches["items"][0] == full["data"]["matches"]["items"][1] and matches["next_offset"] == 2
    assert page["meta"]["truncated"] is True


def test_scan_caps_evidence_per_match_and_says_so(lf, tmp_path):
    content = (ZLIB_BANNER + b"\x00" + bytes(300)) * 4
    capped = lf.dispatch(SCAN, {"path": write(tmp_path, "many.bin", content), "max_evidence": 1})
    zlib = match_named(capped, "zlib")
    assert len(zlib["hits"]) == 1 and zlib["hits_total"] == 4
    assert capped["meta"]["truncated"] is True
    assert any("raise max_evidence" in warning for warning in capped["warnings"])


def test_scan_options_reach_the_core(lf, tmp_path):
    path = write(tmp_path, "blob.bin", library_blob())
    hidden = lf.dispatch(SCAN, {"path": path, "min_confidence": 1})
    assert "zlib" not in names_of(hidden)
    assert any("below the minimum confidence" in note for note in hidden["data"]["notes"])
    assert hidden["data"]["settings"]["min_confidence"] == 1.0
    narrow = lf.dispatch(
        SCAN, {"path": path, "go_buildinfo": False, "rust_crates": False, "source_paths": False, "wide_strings": False}
    )
    assert narrow["data"]["summary"]["rust_crates"] == 0
    assert "github.com/spf13/cobra" not in names_of(narrow)
    assert match_named(narrow, "zlib")["versions"] == ["1.3.1"]  # the UTF-16 banner is not searched
    settings = narrow["data"]["settings"]
    assert settings["wide_strings"] is False and settings["go_buildinfo"] is False


def test_scan_constants_alone(lf, tmp_path):
    crc_table = b"".join(struct.pack("<I", value) for value in _crc32_table()[:16])
    path = write(tmp_path, "crc.bin", bytes(32) + crc_table + bytes(32))
    default = lf.dispatch(SCAN, {"path": path})
    alone = lf.dispatch(SCAN, {"path": path, "constants_alone": True})
    assert default["data"]["summary"]["matches"] == 0
    assert alone["data"]["summary"]["matches"] >= 1 and alone["data"]["settings"]["constants_alone"] is True


def _crc32_table():
    table = []
    for byte in range(256):
        value = byte
        for _ in range(8):
            value = (value >> 1) ^ 0xEDB88320 if value & 1 else value >> 1
        table.append(value)
    return table


def test_scan_disables_signatures(lf, tmp_path):
    path = write(tmp_path, "blob.bin", library_blob())
    result = lf.dispatch(SCAN, {"path": path, "disabled_signatures": ["ZLIB", "category:crypto", "NoSuchLib"]})
    assert result["ok"] is True, result["error"]
    assert "zlib" not in names_of(result)
    info = result["data"]["signature_set"]
    assert info["disabled"] == ["ZLIB", "category:crypto"] and info["unknown_disabled"] == ["NoSuchLib"]
    assert info["count"] < info["builtin"]
    assert any("match no signature: NoSuchLib" in warning for warning in result["warnings"])


def test_scan_limits_the_scanned_bytes(lf, tmp_path):
    content = bytes((1 << 20) + 4096) + ZLIB_BANNER + b"\x00"
    result = lf.dispatch(SCAN, {"path": write(tmp_path, "big.bin", content), "max_scan_mib": 1})
    assert result["ok"] is True, result["error"]
    assert "zlib" not in names_of(result)
    assert result["data"]["file"]["scanned_bytes"] == 1 << 20 and result["data"]["file"]["size"] == len(content)
    assert result["meta"]["truncated"] is True
    assert any("only the first 1 MiB" in warning for warning in result["warnings"])


def test_scan_finds_strings_across_chunk_boundaries(lf, tmp_path, monkeypatch):
    monkeypatch.setattr(adapter, "CHUNK_SIZE", 4096)
    monkeypatch.setattr(adapter, "CHUNK_OVERLAP", 1024)
    content = bytes(4096 - 10) + ZLIB_BANNER + b"\x00" + bytes(9000)
    result = lf.dispatch(SCAN, {"path": write(tmp_path, "chunks.bin", content)})
    assert result["ok"] is True, result["error"]
    zlib = match_named(result, "zlib")
    assert zlib["hits"][0]["file_offset"] == content.index(b"inflate") and zlib["hits_total"] == 1
    assert result["data"]["stats"]["regions"] == 4 and result["data"]["stats"]["bytes_scanned"] == len(content)


def test_scan_with_a_custom_signature_file(lf, tmp_path):
    content = library_blob() + b"\x00acme codec: bad frame header\x00acme codec: checksum mismatch\x00"
    path = write(tmp_path, "acme.bin", content)
    sigs = write(tmp_path, "sigs.json", custom_signature_file())
    result = lf.dispatch(SCAN, {"path": path, "signature_path": sigs})
    assert result["ok"] is True, result["error"]
    assert "AcmeCodec" in names_of(result) and "zlib" not in names_of(result)
    info = result["data"]["signature_set"]
    assert info["custom"] == 1 and info["disabled"] == ["zlib"]
    assert len(result["meta"]["inputs"]) == 2 and result["meta"]["bytes_read"] == len(content) + os.path.getsize(sigs)


@pytest.mark.parametrize(
    "content, fragment",
    [
        (b"\x00\xffnot json", "not a valid lib-fingerprint signature file"),
        (b'{"format": "something-else", "format_version": 2, "signatures": []}', "not a valid lib-fingerprint"),
        (json.dumps({"format": "lib-fingerprint-signatures", "format_version": 2,
                     "signatures": [{"name": "OnlyOne", "error_strings": ["just one string"]}]}).encode(),
         "OnlyOne"),
    ],
)
def test_scan_rejects_bad_signature_files(lf, tmp_path, content, fragment):
    sigs = write(tmp_path, "bad.json", content)
    result = lf.dispatch(SCAN, {"path": write(tmp_path, "blob.bin", library_blob()), "signature_path": sigs})
    assert result["ok"] is False and result["error"]["code"] == "invalid_input"
    assert fragment in result["error"]["message"]


def test_scan_rejects_an_oversized_signature_file(lf, tmp_path):
    sigs = write(tmp_path, "huge.json", b" " * ((4 << 20) + 1))
    result = lf.dispatch(SCAN, {"path": write(tmp_path, "blob.bin", library_blob()), "signature_path": sigs})
    assert result["error"]["code"] == "limit_exceeded" and result["error"]["details"]["max_bytes"] == 4 << 20


def test_scan_input_errors(lf, tmp_path):
    assert lf.dispatch(SCAN, {"path": str(tmp_path / "missing.bin")})["error"]["code"] == "file_not_found"
    assert lf.dispatch(SCAN, {})["error"]["code"] == "invalid_input"
    bad = lf.dispatch(SCAN, {"path": TINY_PE, "min_confidence": 2})
    assert bad["error"]["code"] == "invalid_input" and "$.min_confidence" in bad["error"]["message"]
    assert lf.dispatch(SCAN, {"path": TINY_PE, "max_evidence": 1.0})["error"]["code"] == "invalid_input"
    assert lf.dispatch(SCAN, {"path": TINY_PE, "unknown": 1})["error"]["code"] == "invalid_input"


def test_scan_echoes_unpaired_surrogates_as_encodable_text(lf, tmp_path):
    result = lf.dispatch(SCAN, {"path": write(tmp_path, "blob.bin", library_blob()),
                                "disabled_signatures": ["\ud800bogus", "zlib", "nul\x00name"]})
    assert result["ok"] is True, result["error"]
    json.dumps(result, ensure_ascii=False).encode("utf-8")  # a lone surrogate would raise here
    assert any("match no signature: �bogus" in warning for warning in result["warnings"])
    assert any(warning.startswith("setting ") and "not a usable name" in warning for warning in result["warnings"])
    assert "zlib" not in names_of(result)


def test_paging_offsets_stay_json_safe(lf, tmp_path):
    path = write(tmp_path, "blob.bin", library_blob())
    for name, arguments in ((SCAN, {"path": path}), (SYMBOLS, {"analysis": {"symbols": SQLITE_SYMBOLS}}), (LIST, {})):
        huge = lf.dispatch(name, dict(arguments, offset=1 << 60))
        assert huge["ok"] is False and huge["error"]["code"] == "invalid_input", name
        assert "$.offset" in huge["error"]["message"]
        edge = lf.dispatch(name, dict(arguments, offset=(1 << 53) - 1))
        assert edge["ok"] is True and edge["data"][("signatures" if name == LIST else "matches")]["items"] == []


def test_scan_enforces_the_file_size_limit(lf_registry, tmp_path):
    registry = lf_registry(max_file_bytes=1024)
    result = registry.dispatch(SCAN, {"path": write(tmp_path, "big.bin", bytes(2048))})
    assert result["ok"] is False and result["error"]["code"] == "limit_exceeded"
    assert result["error"]["details"]["max_bytes"] == 1024


def test_results_respect_the_response_size_limit(lf_registry):
    registry = lf_registry(max_response_bytes=65536)
    symbols = [{"address": 0x1000 + 16 * index, "name": f"github.com/org{index}/mod{index}.Run"} for index in range(2000)]
    arguments = {"analysis": {"symbols": symbols}}
    default_page = registry.dispatch(SYMBOLS, arguments)  # the default page of 50 fits
    assert default_page["ok"] is True and default_page["data"]["matches"]["total"] == 2000
    assert default_page["data"]["matches"]["returned"] == 50 and default_page["meta"]["truncated"] is True
    too_big = registry.dispatch(SYMBOLS, dict(arguments, limit=500))
    assert too_big["ok"] is False and too_big["error"]["code"] == "limit_exceeded"
    assert too_big["error"]["details"]["max_response_bytes"] == 65536


class _StandInScannerModule:
    """The real scanner module, except that ``Scanner.feed`` waits for the stop callback (deterministic)."""

    def __init__(self, real):
        class Scanner(real.Scanner):
            def feed(self, data, base=0, should_cancel=None, **kwargs):
                while not should_cancel():
                    time.sleep(0.01)
                return False

        self.Scanner = Scanner


def test_core_cancellation_becomes_a_timeout(lf, tmp_path, monkeypatch):
    real_import = plugins.import_core

    def import_core(plugin_id, pkg, module=""):
        loaded = real_import(plugin_id, pkg, module)
        return _StandInScannerModule(loaded) if module == "scanner" else loaded

    monkeypatch.setattr(plugins, "import_core", import_core)
    path = write(tmp_path, "blob.bin", library_blob())
    result = lf.dispatch(SCAN, {"path": path}, deadline=time.monotonic() + 0.3)
    assert result["ok"] is False and result["error"]["code"] == "timeout"


# ---------------------------------------------------------------------------
# lib-fingerprint.scan_symbols
# ---------------------------------------------------------------------------

SQLITE_SYMBOLS = [
    {"address": "0x1000", "name": "sqlite3_open"},
    {"address": "0x1010", "name": "sqlite3_close"},
    {"address": 4128, "name": "sqlite3_exec"},
    {"address": "0x1030", "name": "sqlite3_libversion", "kind": "FunctionSymbol"},
]
ZSTD_SYMBOLS = [
    {"address": "0x2000", "name": "ZSTD_versionNumber"},
    {"address": "0x2010", "name": "ZSTD_compress"},
]


def test_scan_symbols_identifies_libraries_and_versions(lf):
    analysis = {
        "symbols": SQLITE_SYMBOLS + ZSTD_SYMBOLS + [
            {"address": "0x3000", "name": "github.com/spf13/cobra.(*Command).Execute"},
            {"address": "0x3010", "name": "serde::de::Visitor::visit_bool",
             "raw_name": "_ZN5serde2de7Visitor10visit_bool17h0123456789abcdefE"},
        ],
        "version_texts": [{"address": "0x1030", "symbol": "sqlite3_libversion", "text": "3.45.1"}],
        "version_numbers": [{"address": "0x2000", "symbol": "ZSTD_versionNumber", "value": 10505}],
    }
    result = lf.dispatch(SYMBOLS, {"analysis": analysis})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["address_space"] == "virtual" and data["file"] is None
    sqlite = match_named(result, "SQLite")
    assert sqlite["version"] == "3.45.1" and sqlite["category"] == "database"
    assert sqlite["hits"][0] == {
        "kind": "symbol", "address_space": "virtual", "address": "0x1000", "file_offset": None, "length": 0,
        "text": "sqlite3_open", "encoding": None,
    }
    assert match_named(result, "Zstandard")["version"] == "1.5.5"
    assert match_named(result, "github.com/spf13/cobra")["category"] == "go-module"
    assert match_named(result, "serde")["category"] == "rust-crate"
    assert data["symbols"] == {
        "supplied": 8, "examined": 8, "skipped_imports": 0, "version_texts_supplied": 1,
        "version_numbers_supplied": 1, "versions_recorded": 2, "unknown_version_symbols": 0,
    }
    assert data["version_functions"] == [
        {"address": "0x1030", "symbol": "sqlite3_libversion", "kind": "FunctionSymbol", "returns": "text",
         "value_supplied": True},
        {"address": "0x2000", "symbol": "ZSTD_versionNumber", "kind": None, "returns": "number",
         "value_supplied": True},
    ]
    assert result["meta"]["analysis_source"] == "caller_supplied" and result["meta"]["bytes_read"] == 0


def test_version_numbers_may_be_text(lf):
    analysis = {"symbols": ZSTD_SYMBOLS,
                "version_numbers": [{"address": "0x2000", "symbol": "ZSTD_versionNumber", "value": "0x2909"}]}
    result = lf.dispatch(SYMBOLS, {"analysis": analysis})
    assert result["ok"] is True, result["error"]
    assert match_named(result, "Zstandard")["version"] == "1.5.5"  # 0x2909 = 10505
    # a 64-bit constant is text (a JSON integer that large is refused); implausible as a version, it is ignored
    analysis["version_numbers"].append({"address": "0x2000", "symbol": "ZSTD_versionNumber",
                                        "value": "0xffffffffffffffff"})
    result = lf.dispatch(SYMBOLS, {"analysis": analysis})
    assert result["ok"] is True and match_named(result, "Zstandard")["version"] == "1.5.5"
    analysis["version_numbers"][-1]["value"] = (1 << 64) - 1
    assert lf.dispatch(SYMBOLS, {"analysis": analysis})["error"]["code"] == "invalid_input"


def test_scan_symbols_lists_version_functions_still_needing_values(lf):
    result = lf.dispatch(SYMBOLS, {"analysis": {"symbols": SQLITE_SYMBOLS + ZSTD_SYMBOLS}})
    assert result["ok"] is True, result["error"]
    pending = {item["symbol"]: item for item in result["data"]["version_functions"]}
    assert pending["sqlite3_libversion"]["value_supplied"] is False and pending["sqlite3_libversion"]["returns"] == "text"
    assert pending["ZSTD_versionNumber"]["returns"] == "number"
    assert match_named(result, "SQLite")["version"] is None
    assert any("without their return value" in warning for warning in result["warnings"])


def test_scan_symbols_skips_imports_like_the_plugin(lf):
    imports = [dict(item, kind="ImportedFunctionSymbol") for item in SQLITE_SYMBOLS]
    result = lf.dispatch(SYMBOLS, {"analysis": {"symbols": imports}})
    assert result["ok"] is True, result["error"]
    assert result["data"]["symbols"]["skipped_imports"] == 4 and result["data"]["symbols"]["examined"] == 0
    assert result["data"]["summary"]["matches"] == 0
    assert any("skipped as an import" in warning for warning in result["warnings"])
    assert any("no library was recognised in the supplied data" in warning for warning in result["warnings"])


def test_scan_symbols_accepts_common_spellings_of_symbol_kinds(lf):
    spellings = ["SymbolType.FunctionSymbol", "function", "Function", "LIBRARYFUNCTIONSYMBOL"]
    symbols = [dict(item, kind=kind) for item, kind in zip(SQLITE_SYMBOLS, spellings)]
    symbols.append({"address": "0x5000", "name": "sqlite3_prepare_v2", "kind": "SymbolType.ImportedFunctionSymbol"})
    result = lf.dispatch(SYMBOLS, {"analysis": {"symbols": symbols}})
    assert result["ok"] is True, result["error"]
    assert result["data"]["symbols"]["examined"] == 4 and result["data"]["symbols"]["skipped_imports"] == 1
    assert "SQLite" in names_of(result)
    assert result["data"]["version_functions"][0]["kind"] == "LibraryFunctionSymbol"


def test_symbol_records_check_the_time_limit_periodically(monkeypatch):
    class Ctx:
        checks = 0

        def check(self):
            Ctx.checks += 1

    class StubScanner:
        version_symbol_names = frozenset()

    monkeypatch.setattr(adapter, "SYMBOL_CHECK_INTERVAL", 2)
    items = [{"address": index, "name": f"f{index}"} for index in range(5)]
    records = list(adapter._symbol_records(items, StubScanner(), {"skipped_imports": 0}, [], Ctx()))
    assert len(records) == 5 and Ctx.checks == 3


def test_scan_symbols_lists_a_version_function_supplied_twice_once(lf):
    # bn_functions and list_exports overlap: the same exported version function arrives twice
    twice = [{"address": "0x1000", "name": "sqlite3_libversion"}, {"address": "0x1000", "name": "sqlite3_libversion"}]
    result = lf.dispatch(SYMBOLS, {"analysis": {"symbols": twice}})
    assert result["ok"] is True, result["error"]
    assert result["data"]["version_functions"] == [
        {"address": "0x1000", "symbol": "sqlite3_libversion", "kind": None, "returns": "text",
         "value_supplied": False},
    ]
    assert any(warning.startswith("1 version function(s) were found") for warning in result["warnings"])
    assert result["meta"]["truncated"] is False


def test_scan_symbols_says_when_version_functions_are_capped(lf, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_VERSION_SYMBOLS", 2)
    symbols = [{"address": 0x1000 + 16 * index, "name": "sqlite3_libversion"} for index in range(4)]
    symbols.append(dict(symbols[-1]))  # a duplicate of a dropped one is not counted again
    result = lf.dispatch(SYMBOLS, {"analysis": {"symbols": symbols}})
    assert result["ok"] is True, result["error"]
    assert [item["address"] for item in result["data"]["version_functions"]] == ["0x1000", "0x1010"]
    assert result["meta"]["truncated"] is True
    assert any("only the first 2 version functions" in warning and "2 more" in warning
               for warning in result["warnings"])
    monkeypatch.setattr(adapter, "MAX_VERSION_SYMBOLS", 256)
    full = lf.dispatch(SYMBOLS, {"analysis": {"symbols": symbols}})
    assert len(full["data"]["version_functions"]) == 4 and full["meta"]["truncated"] is False


def test_scan_symbols_says_when_the_core_drops_go_modules_and_crates(lf, monkeypatch):
    scanner_module = plugins.import_core(adapter.PLUGIN_ID, adapter.PACKAGE, "scanner")
    monkeypatch.setattr(scanner_module, "MAX_GO_PACKAGES", 2)
    symbols = [{"address": 0x1000 + 16 * index, "name": f"github.com/org{index}/mod{index}.Run"} for index in range(4)]
    result = lf.dispatch(SYMBOLS, {"analysis": {"symbols": symbols}})
    assert result["ok"] is True, result["error"]
    assert result["data"]["summary"]["go_modules"] == 2 and result["meta"]["truncated"] is True
    assert any("at most 2 Go modules" in warning for warning in result["warnings"])
    monkeypatch.setattr(scanner_module, "MAX_GO_PACKAGES", 4096)
    full = lf.dispatch(SYMBOLS, {"analysis": {"symbols": symbols}})
    assert full["data"]["summary"]["go_modules"] == 4 and full["meta"]["truncated"] is False


def test_scan_symbols_ignores_values_of_unknown_functions(lf):
    analysis = {"version_texts": [{"address": "0x10", "symbol": "my_version", "text": "1.2.3"}],
                "version_numbers": [{"address": "0x20", "symbol": "other_version", "value": 10203}]}
    result = lf.dispatch(SYMBOLS, {"analysis": analysis})
    assert result["ok"] is True, result["error"]
    assert result["data"]["symbols"]["unknown_version_symbols"] == 2
    assert result["data"]["symbols"]["versions_recorded"] == 0
    assert any("name no version function" in warning for warning in result["warnings"])


def test_scan_symbols_combines_file_bytes_and_symbols(lf, tmp_path):
    path = write(tmp_path, "blob.bin", library_blob())
    result = lf.dispatch(SYMBOLS, {"analysis": {"symbols": SQLITE_SYMBOLS}, "path": path, "min_symbol_hits": 2})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["file"]["name"] == "blob.bin" and data["file"]["scanned_bytes"] == len(library_blob())
    zlib_hit = match_named(result, "zlib")["hits"][0]
    assert zlib_hit["address_space"] == "file" and isinstance(zlib_hit["file_offset"], int)
    assert zlib_hit["address"] is None
    assert match_named(result, "SQLite")["hits"][0]["address"] == "0x1000"
    assert data["settings"]["min_symbol_hits"] == 2
    assert any("file offsets" in warning for warning in result["warnings"])


def test_scan_symbols_with_an_empty_file_only(lf, tmp_path):
    result = lf.dispatch(SYMBOLS, {"analysis": {}, "path": write(tmp_path, "empty.bin", b"")})
    assert result["ok"] is True, result["error"]
    assert result["data"]["file"]["scanned_bytes"] == 0 and result["data"]["summary"]["matches"] == 0
    assert any("empty.bin is empty" in warning for warning in result["warnings"])


def test_scan_symbols_explains_pre_118_go_pointer_headers_in_the_file(lf, tmp_path):
    header = b"\xff Go buildinf:" + bytes([8, 0]) + struct.pack("<QQ", 0x4A0000, 0x4A0100)
    path = write(tmp_path, "old-go.bin", aligned(bytes(16), header + bytes(32)))
    result = lf.dispatch(SYMBOLS, {"analysis": {"symbols": SQLITE_SYMBOLS}, "path": path})
    assert result["ok"] is True, result["error"]
    assert any("pre-1.18 pointer format" in warning for warning in result["warnings"])


def test_scan_symbols_min_symbol_hits(lf):
    two = [{"address": "0x1000", "name": "sqlite3_open"}, {"address": "0x1010", "name": "sqlite3_close"}]
    default = lf.dispatch(SYMBOLS, {"analysis": {"symbols": two}})
    relaxed = lf.dispatch(SYMBOLS, {"analysis": {"symbols": two}, "min_symbol_hits": 2})
    assert "SQLite" not in names_of(default) and "SQLite" in names_of(relaxed)


def test_scan_symbols_input_errors(lf):
    empty = lf.dispatch(SYMBOLS, {"analysis": {"symbols": [], "version_texts": []}})
    assert empty["error"]["code"] == "invalid_input" and "analysis is empty" in empty["error"]["message"]
    missing = lf.dispatch(SYMBOLS, {"analysis": {"symbols": [{"address": "0x1000"}]}})
    assert missing["error"]["code"] == "invalid_input" and "$.analysis.symbols[0]" in missing["error"]["message"]
    extra = lf.dispatch(SYMBOLS, {"analysis": {"functions": []}})
    assert extra["error"]["code"] == "invalid_input"
    bad_address = lf.dispatch(SYMBOLS, {"analysis": {"symbols": [{"address": "main", "name": "x"}]}})
    assert bad_address["error"]["code"] == "invalid_input"
    assert lf.dispatch(SYMBOLS, {})["error"]["code"] == "invalid_input"


def test_scan_symbols_with_a_custom_signature_file(lf, tmp_path):
    document = {
        "format": "lib-fingerprint-signatures",
        "format_version": 2,
        "signatures": [{"name": "AcmeNet", "category": "network", "symbol_prefixes": ["acmenet_"]}],
    }
    sigs = write(tmp_path, "sigs.json", json.dumps(document).encode())
    symbols = [{"address": hex(0x5000 + 16 * index), "name": f"acmenet_{word}"}
               for index, word in enumerate(("open", "send", "close"))]
    result = lf.dispatch(SYMBOLS, {"analysis": {"symbols": symbols}, "signature_path": sigs})
    assert result["ok"] is True, result["error"]
    assert "AcmeNet" in names_of(result) and result["data"]["signature_set"]["custom"] == 1


# ---------------------------------------------------------------------------
# lib-fingerprint.list_signatures
# ---------------------------------------------------------------------------

def test_list_signatures(lf):
    result = lf.dispatch(LIST, {})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["builtin_total"] == data["signatures"]["total"] > 100
    assert "compression" in data["categories"] and len(data["digest"]) == 64
    zlib = next(item for item in data["signatures"]["items"] if item["name"] == "zlib")
    assert zlib["category"] == "compression" and zlib["evidence"]["version_patterns"] >= 1


def test_list_signatures_filters_and_pages(lf):
    database = lf.dispatch(LIST, {"category": "database", "limit": 1})
    assert database["data"]["signatures"]["returned"] == 1 and database["data"]["signatures"]["total"] > 1
    assert database["meta"]["truncated"] is True
    assert database["data"]["signatures"]["items"][0]["category"] == "database"
    sqlite = lf.dispatch(LIST, {"query": "sqlite"})
    item = sqlite["data"]["signatures"]["items"][0]
    assert item["name"] == "SQLite" and "sqlite3_libversion" in item["version_symbols"]
    none = lf.dispatch(LIST, {"query": "no such library at all"})
    assert none["ok"] is True and none["data"]["signatures"]["items"] == []
    assert any("no built-in signature" in warning for warning in none["warnings"])
    assert lf.dispatch(LIST, {"category": "bogus"})["error"]["code"] == "invalid_input"


# ---------------------------------------------------------------------------
# real system binaries (opt-in: BN_ORCH_REAL_BINARIES=1)
# ---------------------------------------------------------------------------

@realbin.requires_real_binaries
def test_real_system_binaries(lf_registry):
    binaries = realbin.system_binaries()
    if not binaries:
        pytest.skip("no system binaries on this platform")
    for path in binaries:
        registry = lf_registry(allowed_roots=(os.path.dirname(path),))
        result = registry.dispatch(SCAN, {"path": path})
        assert result["ok"] is True, (path, result["error"])
        data = result["data"]
        assert data["file"]["format"] in realbin.NATIVE_FORMATS["linux" if sys.platform.startswith("linux") else sys.platform]
        assert data["stats"]["bytes_scanned"] == data["file"]["size"] == data["file"]["scanned_bytes"]
        assert data["matches"]["total"] == data["summary"]["matches"]


@realbin.requires_real_binaries
@pytest.mark.parametrize("name", ["notepad.exe", "cmd.exe"])
def test_real_windows_binaries_are_not_go_or_rust(lf_registry, name):
    path = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", name)
    if not os.path.isfile(path):
        pytest.skip(f"{name} is not available on this machine")
    registry = lf_registry(allowed_roots=(os.path.dirname(path),))
    result = registry.dispatch(SCAN, {"path": path})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["file"]["format"] == "pe"
    assert data["summary"]["go_modules"] == 0 and data["summary"]["rust_crates"] == 0
    assert all(item["category"] not in ("go-module", "rust-crate") for item in data["matches"]["items"])
    assert "Go runtime" not in names_of(result)


@realbin.requires_real_binaries
@pytest.mark.parametrize("name", ["notepad.exe", "cmd.exe", "curl.exe", "winsqlite3.dll"])
def test_real_windows_binaries_match_a_direct_core_scan(lf_registry, name):
    """The tool reports exactly what the plugin's raw scan (one core Scanner over the file bytes) reports."""
    path = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", name)
    if not os.path.isfile(path):
        pytest.skip(f"{name} is not available on this machine")
    registry = lf_registry(allowed_roots=(os.path.dirname(path),))
    result = registry.dispatch(SCAN, {"path": path, "max_evidence": 512, "limit": 500})
    assert result["ok"] is True, result["error"]
    scanner_module = plugins.import_core(adapter.PLUGIN_ID, adapter.PACKAGE, "scanner")
    config_module = plugins.import_core(adapter.PLUGIN_ID, adapter.PACKAGE, "config")
    signatures = plugins.import_core(adapter.PLUGIN_ID, adapter.PACKAGE, "signatures").SIGNATURES
    run, _problems = config_module.config_from_values({})
    scanner = scanner_module.Scanner(signatures, run.scan, address_space="file")
    with open(path, "rb") as handle:
        assert scanner.feed(handle.read(), 0) is True
    expected = sorted((m.lib, m.version, tuple(m.versions), m.category, tuple((h.kind, h.offset) for h in m.hits))
                      for m in scanner.results())
    got = sorted((m["name"], m["version"], tuple(m["versions"]), m["category"],
                  tuple((h["kind"], h["file_offset"]) for h in m["hits"])) for m in result["data"]["matches"]["items"])
    assert got == expected
    assert result["data"]["notes"] == list(scanner.stats.notes)
