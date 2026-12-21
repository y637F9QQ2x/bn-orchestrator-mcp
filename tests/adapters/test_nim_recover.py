"""nim-recover adapter tests (need a nim-recover checkout: see conftest.PLUGIN_ROOTS).

The ELF program below is bundled as a zlib-compressed, base64-encoded constant.  It is synthetic (no
compiler output, no third-party code): a 1136-byte little-endian ELF64 x86-64 executable assembled by
hand for this test, with

* a ``.text`` code section at 0x1000 (executable, no bytes of interest),
* a ``.rodata`` section at 0x2000 holding six NimStringV2 literals (one with a NimStringV2 constant that
  points at it), the Nim runtime markers ``fatal.nim`` / ``sysFatal`` / ``NilAccessDefect`` and the SIGSEGV
  message, a Nim 1.6 inheritance chain ``|unknown.main.Dog:ObjectType|...|RootObj|``, a standard-library
  source path ``/root/nim-2.2.0/lib/pure/strutils.nim`` and one statically initialised ``TNimTypeV2`` record
  naming ``unknown.main.Widget:ObjectType``,
* a ``.symtab`` with three Nim-mangled function symbols (``greet__main_u56``, ``NimMainModule``,
  ``split__stdZstrutils_u12``).

It exercises every list of the analyze output: demangled symbols, modules (a project and a standard-library
module), string literals with a reference, type chains, type information records and source paths.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import struct
import time
import zlib

import pytest
from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REQUIRE_PLUGINS
from fixtures.builders import build_elf_header, build_macho_header, build_tiny_pe

from bn_orchestrator import plugins
from bn_orchestrator.adapters import nim_recover as adapter
from bn_orchestrator.adapters.base import BN_ANALYSIS, NONE, RAW_BYTES, StrictValidator, ToolSpec
from bn_orchestrator.config import Config
from bn_orchestrator.manifest import validate_fragment
from bn_orchestrator.registry import Registry

NIM_ELF_SHA256 = "c93cb168fb251d8f519cec45870360f044438026dbc0e804d6a9f9ec5b3f759e"
NIM_ELF = zlib.decompress(base64.b64decode("""
eNqdUs1u1DAQngRoKypE6aXcam70gFNWgkp7gK7UH1WiIFFEJS6Ld+OkBseO7DFlpUp9hb5VrzwKj4CbOGySglbqSI5nvvE39peZ
y/13B3EUQWMxvIEqWoOO/Y7n/m74LsEDuFpgq4FyxqXU5FwbmVbAw4DnhnMUKh+SGngU8FOtM5IZXZA9nbfOK1EQYUnmVA2sB/wH
k44T7ZB4nmEq53ViKeTZZJryDGC1ERHuyxgySX1VsDN7cBPAeyFH0ym3do9nfIpwcnR4sn/4eUiOpOQ5k8SiNiznhFWnKHk+QuRF
iQQ1MZyl9buVkG+34MKp70qfK1owoajXMvww+earfpqVvJsb+Ucw2U5/1Bp9eAGJ8V7i8y8GdEC3EykmSekMTywah0LaSkBlnZKn
Is05tkrOe9i0dwWiTp/LZ3Ani6peRLfm5knA13r4ZsBJD4dqIMbjm/eP3avXvhvFsfePdeokB1tK4bMW0y+N9rF7OQCgyH8iUKNT
30OgdlYgm/gdTb2fBe8uuvpxNJ+rv3p3u2N16z83thz4cW8Ov4bwV+/ClR7/cZvbsu24W+d+uKfhPw37hl/3/sG/CvydBfo3/8O/
DvytBfw/dkqsvA==
"""))

DEMANGLE = "nim-recover.demangle"
ANALYZE = "nim-recover.analyze"
CLASSIFY = "nim-recover.classify_symbols"
ALL = (DEMANGLE, ANALYZE, CLASSIFY)

BN_SYMBOLS = [
    {"address": "0x1000", "name": "greet__main_u56", "is_function": True},
    {"address": 0x1010, "name": "NimMainModule"},  # is_function defaults to true
    {"address": "0x1020", "name": "split__stdZstrutils_u12", "is_function": True},
    {"address": "0x2000", "name": "data__main_u9", "is_function": False},
    {"address": "0x3000", "name": "plain_c_function", "is_function": True},  # not a Nim name
]


# ---------------------------------------------------------------------------
# fixtures and helpers
# ---------------------------------------------------------------------------


def write(tmp_path, name: str, data: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


@pytest.fixture
def nim_elf(tmp_path) -> str:
    assert hashlib.sha256(NIM_ELF).hexdigest() == NIM_ELF_SHA256
    return write(tmp_path, "hello", NIM_ELF)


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
    assert names == list(ALL)
    requirements = {DEMANGLE: NONE, ANALYZE: RAW_BYTES, CLASSIFY: BN_ANALYSIS}
    for spec in adapter.TOOLS:
        assert isinstance(spec, ToolSpec) and spec.plugin == "nim-recover" and len(spec.name) <= 40
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) >= set(spec.data_schema.get("properties", {}))
        assert spec.input_schema["additionalProperties"] is False
        for argument in spec.input_schema["properties"].values():
            assert argument["description"].strip()
        assert spec.requirement == requirements[spec.name]
        assert bool(spec.bn_sources) is (spec.requirement == BN_ANALYSIS)
    assert adapter.PLUGIN_ID == "nim-recover" and adapter.PACKAGE == plugins.KNOWN_PLUGINS["nim-recover"]


def test_manifest_fragment_lists_exactly_the_tools():
    path = os.path.join(os.path.dirname(adapter.__file__), "..", "manifest", "nim-recover.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    fragment = validate_fragment(json.loads(raw.decode("utf-8")), "nim-recover.json")
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in adapter.TOOLS}
    assert fragment["source"] == {"repo": "y637F9QQ2x/nim-recover", "ref": "1.0.4"}


def test_missing_plugin_still_lists_the_tools(tmp_path):
    plugins.configure(())
    registry = Registry(adapter.TOOLS, Config(allowed_roots=(str(tmp_path),), include_timing=False))
    path = write(tmp_path, "hello", NIM_ELF)
    arguments = {
        DEMANGLE: {"names": ["greet__main_u56"]},
        ANALYZE: {"path": path},
        CLASSIFY: {"analysis": {"symbols": []}},
    }
    for name in ALL:
        assert registry.get(name) is not None
        assert code(registry.dispatch(name, arguments[name])) == "plugin_unavailable", name


# ---------------------------------------------------------------------------
# nim-recover.demangle (none)
# ---------------------------------------------------------------------------


def test_demangle_decodes_the_schemes(plugin_registry):
    names = ["greet__main_u56", "NimMainModule", "raiseOverflow", "NTIv2__abcdef_",
             "_ZN4main5greetE6string", "not_a_nim_name"]
    result = plugin_registry("nim-recover").dispatch(DEMANGLE, {"names": names})
    data = ok(result)
    assert data["count"] == 6 and data["matched"] == 5
    by_raw = {item["raw"]: item for item in data["results"]["items"]}
    greet = by_raw["greet__main_u56"]["symbol"]
    assert greet["kind"] == "proc" and greet["qualified"] == "main::greet" and greet["scheme"] == "nim-1.6"
    assert greet["counter"] == "u56" and greet["module"]["category"] == "project"
    assert by_raw["NimMainModule"]["symbol"]["kind"] == "main"
    assert by_raw["raiseOverflow"]["symbol"]["module"]["name"] == "system"
    assert by_raw["NTIv2__abcdef_"]["symbol"]["kind"] == "rtti"
    cpp = by_raw["_ZN4main5greetE6string"]["symbol"]
    assert cpp["scheme"] == "nim-itanium" and cpp["wrapper"] == "" and cpp["params"] == ["string"]
    assert cpp["owner"] == "main"
    assert by_raw["not_a_nim_name"] == {"raw": "not_a_nim_name", "matched": False, "symbol": None}


def test_demangle_pages_and_warns_when_nothing_matches(plugin_registry):
    registry = plugin_registry("nim-recover")
    paged = registry.dispatch(DEMANGLE, {"names": ["greet__main_u56", "NimMainModule"], "limit": 1})
    page = ok(paged)["results"]
    assert page["returned"] == 1 and page["next_offset"] == 1 and page["total"] == 2
    assert paged["meta"]["truncated"] is True
    none = registry.dispatch(DEMANGLE, {"names": ["plain_c", "also_not_nim"]})
    assert ok(none)["matched"] == 0
    assert any("is a Nim symbol" in warning for warning in none["warnings"])


def test_demangle_rejects_empty_names(plugin_registry):
    assert code(plugin_registry("nim-recover").dispatch(DEMANGLE, {"names": []})) == "invalid_input"


# ---------------------------------------------------------------------------
# nim-recover.analyze (raw_bytes)
# ---------------------------------------------------------------------------


def test_analyze_recovers_everything(plugin_registry, nim_elf):
    result = plugin_registry("nim-recover").dispatch(ANALYZE, {"path": nim_elf})
    data = ok(result)
    assert data["file"] == {"name": "hello", "size": 1136, "format": "elf"}
    assert data["pointer_size"] == 8 and data["big_endian"] is False
    assert data["detection"]["is_nim"] is True and data["detection"]["score"] > 10
    assert data["build"]["nim_version"] == "2.2.0" and data["build"]["memory"] == "ARC/ORC (NimStringV2)"
    assert data["build"]["backend"] == "C"
    assert data["symbol_count"] == 3
    symbols = {item["raw"]: item for item in data["symbols"]}
    assert symbols["greet__main_u56"]["qualified"] == "main::greet"
    assert symbols["greet__main_u56"]["module"]["category"] == "project"
    assert symbols["split__stdZstrutils_u12"]["module"]["name"] == "strutils"
    modules = {tuple(m["component"]): m for m in data["modules"]}
    assert ("Nim", "Project", "main") in modules and ("Nim", "Standard library", "strutils") in modules
    assert modules[("Nim", "Project", "main")]["function_count"] == 1
    strings = data["strings"]
    assert strings["kind"] == "v2" and strings["total"] == 6
    literals = {item["value"]: item for item in strings["literals"]["items"]}
    assert "hello world" in literals and literals["hello world"]["refs"]
    assert data["type_chains"][0]["types"][0] == "main.Dog"
    assert data["type_infos"][0]["type"] == "main.Widget" and data["type_infos"][0]["align"] == 8
    paths = {item["path"] for item in data["source_paths"]}
    assert "/root/nim-2.2.0/lib/pure/strutils.nim" in paths


def test_analyze_pages_the_string_literals(plugin_registry, nim_elf):
    result = plugin_registry("nim-recover").dispatch(ANALYZE, {"path": nim_elf, "limit": 2})
    page = ok(result)["strings"]["literals"]
    assert page["returned"] == 2 and page["total"] == 6 and page["next_offset"] == 2
    assert result["meta"]["truncated"] is True


def test_analyze_without_symbols_or_strings(plugin_registry, nim_elf):
    registry = plugin_registry("nim-recover")
    data = ok(registry.dispatch(ANALYZE, {"path": nim_elf, "symbols": False, "strings": False}))
    assert data["symbols"] == [] and data["symbol_count"] == 0 and data["strings"] is None
    assert "symbols" not in data["decoded"] and "strings" not in data["decoded"] and "rtti" in data["decoded"]


def test_analyze_caps_lists(plugin_registry, nim_elf, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_SYMBOLS_OUT", 1)
    result = plugin_registry("nim-recover").dispatch(ANALYZE, {"path": nim_elf})
    data = ok(result)
    assert len(data["symbols"]) == 1 and data["symbol_count"] == 3
    assert result["meta"]["truncated"] is True
    assert any("demangled symbols" in warning for warning in result["warnings"])


def test_analyze_maps_a_pe_file(plugin_registry, tmp_path):
    path = write(tmp_path, "tiny.exe", build_tiny_pe())
    result = plugin_registry("nim-recover").dispatch(ANALYZE, {"path": path})
    data = ok(result)
    assert data["file"]["format"] == "pe" and data["detection"]["is_nim"] is False
    assert data["strings"]["literals"]["items"] == [] and data["symbols"] == []
    assert any("does not look like a Nim binary" in warning for warning in result["warnings"])
    assert any("symbol-table parsing is only available for ELF" in warning for warning in result["warnings"])


def test_analyze_rejects_empty_and_other_formats(plugin_registry, tmp_path):
    registry = plugin_registry("nim-recover")
    empty = registry.dispatch(ANALYZE, {"path": write(tmp_path, "empty.bin", b"")})
    assert code(empty) == "unsupported_binary" and "is empty" in empty["error"]["message"]
    for name, content in (("x.macho", build_macho_header()), ("dos.exe", b"MZ" + bytes(62))):
        result = registry.dispatch(ANALYZE, {"path": write(tmp_path, name, content)})
        assert code(result) == "unsupported_binary", name


def test_analyze_stripped_elf_has_no_sections(plugin_registry, tmp_path):
    path = write(tmp_path, "stripped.elf", build_elf_header())  # e_shnum == 0
    result = plugin_registry("nim-recover").dispatch(ANALYZE, {"path": path})
    assert code(result) == "unsupported_binary" and "no ELF section headers" in result["error"]["message"]


def test_analyze_reports_a_broken_section_table(plugin_registry, tmp_path):
    header = bytearray(build_elf_header())
    struct.pack_into("<Q", header, 0x28, 0x1000)  # e_shoff past the 64-byte file
    struct.pack_into("<H", header, 0x3A, 64)       # e_shentsize
    struct.pack_into("<H", header, 0x3C, 5)        # e_shnum
    result = plugin_registry("nim-recover").dispatch(ANALYZE, {"path": write(tmp_path, "bad.elf", bytes(header))})
    assert code(result) == "analysis_failed" and "section table" in result["error"]["message"]


# ---------------------------------------------------------------------------
# nim-recover.classify_symbols (bn_analysis)
# ---------------------------------------------------------------------------


def test_classify_symbols_plans_names_and_modules(plugin_registry):
    result = plugin_registry("nim-recover").dispatch(CLASSIFY, {"analysis": {"symbols": BN_SYMBOLS}})
    data = ok(result)
    assert data["is_nim"] is True and data["score"] > 10
    assert data["symbol_count"] == 5 and data["demangled_count"] == 4
    entries = {item["raw"]: item for item in data["entries"]["items"]}
    assert entries["greet__main_u56"]["full_name"] == "main::greet"
    assert entries["greet__main_u56"]["component_path"] == ["Nim", "Project", "main"]
    assert entries["NimMainModule"]["full_name"] is None and entries["NimMainModule"]["short_name"] is None
    assert entries["data__main_u9"]["function"] is False
    modules = {m["module"]["name"]: m for m in data["modules"]}
    assert modules["main"]["function_count"] == 1 and modules["main"]["data_count"] == 1
    assert "strutils" in modules and modules["strutils"]["module"]["category"] == "stdlib"
    assert result["meta"]["analysis_source"] == "caller_supplied"


def test_classify_symbols_pages_entries(plugin_registry):
    result = plugin_registry("nim-recover").dispatch(CLASSIFY, {"analysis": {"symbols": BN_SYMBOLS}, "limit": 1})
    page = ok(result)["entries"]
    assert page["returned"] == 1 and page["total"] == 4 and page["next_offset"] == 1
    assert result["meta"]["truncated"] is True


def test_classify_symbols_empty_is_an_honest_negative(plugin_registry):
    result = plugin_registry("nim-recover").dispatch(CLASSIFY, {"analysis": {"symbols": []}})
    data = ok(result)
    assert data["is_nim"] is False and data["demangled_count"] == 0 and data["entries"]["items"] == []
    assert any("no symbols were supplied" in warning for warning in result["warnings"])


def test_classify_symbols_rejects_bad_analysis(plugin_registry):
    registry = plugin_registry("nim-recover")
    bad = registry.dispatch(CLASSIFY, {"analysis": {"symbols": [{"name": "x"}]}})  # no address
    assert code(bad) == "invalid_input"
    extra = registry.dispatch(CLASSIFY, {"analysis": {"symbols": [], "functions": []}})
    assert code(extra) == "invalid_input"


# ---------------------------------------------------------------------------
# cancellation (stand-in core)
# ---------------------------------------------------------------------------


def test_core_cancellation_becomes_a_timeout(plugin_registry, nim_elf, monkeypatch):
    registry = plugin_registry("nim-recover")
    errors = plugins.import_core("nim-recover", "nim_recover", "errors")
    real_import = plugins.import_core

    def fake(plugin_id, pkg, module=""):
        real = real_import(plugin_id, pkg, module)
        if module == "recover":
            class Stub:
                SymbolInput = real.SymbolInput
                RecoverOptions = real.RecoverOptions
                component_path = staticmethod(real.component_path)

                @staticmethod
                def analyze(image, symbols=(), options=None, *, progress=None, cancelled=None):
                    while cancelled is None or not cancelled():
                        time.sleep(0.01)
                    raise errors.AnalysisCancelled("analysis cancelled")
            return Stub
        return real

    monkeypatch.setattr(plugins, "import_core", fake)
    result = registry.dispatch(ANALYZE, {"path": nim_elf}, deadline=time.monotonic() + 0.3)
    assert code(result) == "timeout"


# ---------------------------------------------------------------------------
# container mapping edge cases (the pure ELF / PE mappers)
# ---------------------------------------------------------------------------


def build_nim_pe() -> bytes:
    """A PE32+ (AMD64) with a .text code section and a .rdata data section holding Nim content."""
    content = (struct.pack("<Q", len(b"hello from pe") | (1 << 62)) + b"hello from pe\0"
               + b"fatal.nim\0")
    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    coff = struct.pack("<HHIIIHH", 0x8664, 2, 0, 0, 0, 0xF0, 0x0022)
    optional = struct.pack(
        "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
        0x20B, 14, 0, 0x200, 0x200, 0, 0x1000, 0x1000, 0x140000000, 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0,
        0x3000, 0x200, 0, 3, 0x8160, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
    ) + bytes(16 * 8)
    text = struct.pack("<8sIIIIIIHHI", b".text", 3, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    rdata = struct.pack("<8sIIIIIIHHI", b".rdata", len(content), 0x2000, 0x200, 0x400, 0, 0, 0, 0, 0x40000040)
    headers = bytes(dos) + b"PE\0\0" + coff + optional + text + rdata
    headers += bytes(0x200 - len(headers))
    body = b"\x90" * 0x200 + content + bytes(0x200 - len(content))
    return headers + body


def test_analyze_maps_a_pe_data_section(plugin_registry, tmp_path):
    path = write(tmp_path, "nim.exe", build_nim_pe())
    data = ok(plugin_registry("nim-recover").dispatch(ANALYZE, {"path": path}))
    assert data["file"]["format"] == "pe" and data["pointer_size"] == 8
    values = {item["value"] for item in data["strings"]["literals"]["items"]}
    assert "hello from pe" in values


def test_map_pe_edges():
    # a valid two-section PE: the exec section becomes a code range, the data section a region
    regions, pe_code, syms, ptrsize, big_endian = adapter._map_pe("x", build_nim_pe())
    assert regions and pe_code and syms == [] and ptrsize == 8 and big_endian is False
    assert regions[0][0] == 0x140002000  # image base + rva of .rdata
    # a PE signature but an unknown optional-header magic
    bad = bytearray(0x5C)
    bad[0:2] = b"MZ"
    struct.pack_into("<I", bad, 0x3C, 0x40)
    bad[0x40:0x44] = b"PE\0\0"
    struct.pack_into("<H", bad, 0x46, 1)       # NumberOfSections
    struct.pack_into("<H", bad, 0x54, 0xF0)    # SizeOfOptionalHeader
    struct.pack_into("<H", bad, 0x58, 0x9999)  # bad magic
    with pytest.raises(adapter.AnalysisError):
        adapter._map_pe("x", bytes(bad))
    # a PE32+ magic whose optional header is cut off before the image base
    short = bytearray(0x5A)
    short[0:2] = b"MZ"
    struct.pack_into("<I", short, 0x3C, 0x40)
    short[0x40:0x44] = b"PE\0\0"
    struct.pack_into("<H", short, 0x46, 1)
    struct.pack_into("<H", short, 0x54, 0xF0)
    struct.pack_into("<H", short, 0x58, 0x20B)
    with pytest.raises(adapter.AnalysisError):
        adapter._map_pe("x", bytes(short))
    # claims more sections than the file can hold: the loop stops at the file's end
    truncated = bytearray(build_nim_pe()[:0x200])
    struct.pack_into("<H", truncated, 0x46, 40)  # NumberOfSections far beyond the file
    regions, _c, _s, _p, _b = adapter._map_pe("x", bytes(truncated))
    assert isinstance(regions, list)


def test_map_elf_and_symbol_edges():
    # an ELF of an unsupported class
    with pytest.raises(adapter.UnsupportedBinaryError):
        adapter._map_elf("x", b"\x7fELF\x09\x01" + bytes(58))
    # a truncated ELF header
    with pytest.raises(adapter.AnalysisError):
        adapter._map_elf("x", b"\x7fELF\x02\x01" + bytes(4))
    # _elf_symbols with no symbol table, a bad string-table link, and a table past the file
    assert adapter._elf_symbols(b"", [(0, 1, 0, 0, 0, 0, 0, 0, 0, 0)], "<", 8) == []
    assert adapter._elf_symbols(b"", [(0, 2, 0, 0, 0, 24, 99, 0, 0, 24)], "<", 8) == []
    assert adapter._elf_symbols(b"", [(0, 2, 0, 0, 0, 24, 0, 0, 0, 24)], "<", 8) == []
    # _cstr with no terminator returns the rest of the buffer
    assert adapter._cstr(b"abc", 0) == "abc"


def test_hex_wraps_a_hostile_address():
    from bn_orchestrator.adapters.base import CallContext, call_scope

    ctx = CallContext("nim-recover.analyze", RAW_BYTES)
    with call_scope(ctx):
        assert adapter._hex((1 << 64) + 0x401000) == "0x401000"
    assert any("modulo 2**64" in warning for warning in ctx.warnings)
    assert adapter._hex((1 << 64) + 5) == "0x5"  # without a context it still wraps


def test_demangle_reuses_repeated_names(plugin_registry):
    data = ok(plugin_registry("nim-recover").dispatch(
        DEMANGLE, {"names": ["greet__main_u56", "greet__main_u56"]}))
    assert data["count"] == 2 and data["matched"] == 2
    assert all(item["symbol"]["qualified"] == "main::greet" for item in data["results"]["items"])


def test_analyze_honours_string_kind_and_reports_the_scan_cap(plugin_registry, nim_elf):
    registry = plugin_registry("nim-recover")
    forced = ok(registry.dispatch(ANALYZE, {"path": nim_elf, "string_kind": "v2"}))
    assert forced["strings"]["kind"] == "v2"
    capped = registry.dispatch(ANALYZE, {"path": nim_elf, "max_strings": 1})
    assert ok(capped)["strings"]["scan_truncated"] is True
    assert any("string literal" in warning for warning in capped["warnings"])
