"""swift-recover adapter tests (need a swift-recover checkout: see conftest.PLUGIN_ROOTS).

The Swift binaries are bundled below as zlib-compressed, base64-encoded constants.  They are synthetic
(no compiler output, no third-party code): the plugin's own test builder ``tests/swiftfixtures.py`` builds
the ``zoo()`` module of every kind of record the analysis reads, and that image is wrapped in a real ELF
(``SWIFT_ELF``) and a real thin Mach-O (``SWIFT_MACHO``) container of three segments.  Both decode to 12
Swift types (7 structs, 3 classes, 2 enums), 1 protocol, 6 conformances, 1 orphan field descriptor and 10
static layouts.  The ELF has native class layouts; the Mach-O has Objective-C interop class layouts.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import time
import zlib
from types import SimpleNamespace

import pytest
from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REQUIRE_PLUGINS, TINY_PE

from bn_orchestrator import plugins
from bn_orchestrator.adapters import swift_recover as adapter
from bn_orchestrator.adapters.base import NONE, RAW_BYTES, StrictValidator, ToolSpec
from bn_orchestrator.config import Config
from bn_orchestrator.manifest import validate_fragment
from bn_orchestrator.registry import Registry

RECOVER = "swift-recover.recover"
REPORT = "swift-recover.report"
LOCATE = "swift-recover.locate_sections"
TOOL_NAMES = [RECOVER, REPORT, LOCATE]

SWIFT_ELF_SHA256 = "c591e7eede089ac0f7b041adf86e5c31f18ac7ea29224335696bdd15dd5644e8"
SWIFT_ELF = zlib.decompress(base64.b64decode("""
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
L/LyRZAHw=
"""))

SWIFT_MACHO_SHA256 = "ea08bfc577f9a868e87a70a4edd957c68f139a552ed15b879343f45601254c1a"
SWIFT_MACHO = zlib.decompress(base64.b64decode("""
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
"""))

SWIFT_ELF32_SHA256 = "fe3fcf177d2c58cb7f7a02bd4862b14a48b30a522f9ecdf19ace379e4d282b33"
SWIFT_ELF32 = zlib.decompress(base64.b64decode("""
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
"""))

SWIFT_MACHO32_SHA256 = "900fcc58623df70852cd0e0ad6d46105bbbcb3dbb8c01522bf51dcd7a2c44cd9"
SWIFT_MACHO32 = zlib.decompress(base64.b64decode("""
eNrtV11oHFUUPjfZmrTGNIaILa2QalOrSE02Wxr/YJNNf03TtNumfQjdTHYnm9HNzDIzaROJJIKKSNEiBQu+hKKg0IcWfehDkUBVUhCtkIeChf
YhiGILRXzQmmT8zp07yWSzWYLPXjj3np/vnHvuuffO3v3hwb35CiIqB5WBIqAYd2gCNApKpZK79zZSqAmqh7ELOB7XkE9CWVMpVx92F9Gl/Fdq
HOtOmfJtChngeOMhojwm5DGYe93CXGnLdNylcxf4XxG+/0oNMRzXNszsCjEmtwgaxNhYUSqGc9rod3em3JG8buv9hTEanxT0IvKYWE0M+OeQUW
GM/FOCHK5T5Spi9Bt6LjOYKYxxHzFuIo/etatci7O8HjcaBMUwxh9eRYy8bbmWsyxGzTZBvIzxVcdYnkc9YmzAeLZkDHk+oiudjzhi9GK8tJo8
NMex0u5IYYwJxODjXlNV+nxPBvNHQ4Y41oBzH4cvj+Whu+nPndFcreBuFfjPCt9/5fyzlkslYrT5dYxXrxyD82FMLzC1GFvWE13FeO3/VrIF9e
Nv0GG+f57nXQb/623Pmy7368rUBZqG7RPYbsF2p3yx7utpEfeIwn4O7ClgbwB7C9gZ4dsfDWHXK+wosJ2wfwPsTWBvKmy1OpdCxT3CeGCfgeIK
sFMqh4iyxWB7HLarsN1VubMvr2sDbALCJGyRiK8vU7Y7sP2O8asCm/zmz3veRKg21zFeBO6v8kVcG9cPOMb8CcxFjOeBuR/C/AQ6B8zHGM8U2B
KgYdjGQmf5TZkb7j70p8APqNqI0N3jNqgZJnVZhulSq2kMajlqt7J03MhkdZfaDVtPu4ZlUnJAy+t0aMjVbdpvmuj36Tn8EFBST9tAtlnDlLBM
F9EY4eqDdER3jJyhI3BnMrnw8yN+nvM8ShokSfwmpaSSpE2Iee5/lPx19MnsidM+xmrpTB7qew05YcliDeOW6mSUjdL/eWnNQG6Q8kuyPyz7V7
l3du433eZot/JKSXwfuBHfegzmFljFOywPk7jMY1PjHmvIxDcLVYm149PFiAqZq/QLVhbjwr6wUBIcU38FuxJ7ZbW7qSmasGx9r63lB4y0A/2e
nKWV0PttmEbI1AZ10rI69duob4ZcLUtpZOWSadnuADnWEHpdw7PhtI4ubdjpnA5jhjtTJ0Pu4CktN4QYOXi/ro8oUX6N5f7Jjqdb0uK8SNmqFu
5hFLoBnFvmnwV/Evw2hRMh3Abo2hWuBvwr4Gsx1oHCuHWQGzzfvxJ8fQEuOMOsq4StWs1VBlv4CfbHQq5Ed0P8LyH+NvjpOV8uh7/6JNB30E3J
+Yi+Bn8t5HMV/KW5xToE+VyA7jO+70VsH0H3IWzni9jeh44Pz7sFNrnf0PXB9kYRvxx0B2DrL2I7AV0Mtg/mlu8Xz/P0vL8PnNcTobW9/MDzjo
JGQZ+CvgfNgGZBdf94XgvoBCgPmgA9tnnp+XChu7cp9IYBPce/p6B29b3uCeG/BXbqb897W/nE4H8F8qiSt0KeBLmQayBzDufA5zb5v9cRyO+B
z4D2QX4L4zRy7WF/UUaZWdRn1t9Hfo81YL09s4sU6GuhPzkr6zDGRaqq93egUq5B8Nxj9Wwr8m4g9XaoUGtkn+0h/zq+NyoG3lFjm+OiaIztKk
aH8jtavxTHc3C5e1WseIl8KlWsuOLHVSy+H+PwL0Ui9N9nFjSDfFFKuogYE1Sa+Nm9Vs0t97/V953i/zlUmiIqv+AO9rT6P+QzKvcutTe0xZd7
lby9QO7YIui/tjxijIPOgiYUfylUZ45cLfw3Za3iI+A3Kr4S/A7FV4UwNeB3Kr4OfCKIg9idAQb8McXzWbMVz2fmjOJ5z79QPNfjS8Xz2oPceA
3BvJx/kBuvKciN1xbkI9e31WnuMPp2+T/rzsE8FMnDGA61HUikEh2tyWRqa6oz2Wrb2gjbjIOm8mneY1ndUmozmqItqePdzFoYpO/B3UdbA3/+
Udyh3hnFjfz6KG5RbxKepTmqJjHkbP8Ca2skig==
"""))


def write(tmp_path, name: str, data: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


@pytest.fixture
def swift_registry(tmp_path):
    """A registry of exactly the swift-recover tools over the real checkout (skips without one, fails on CI)."""

    def build(**overrides) -> Registry:
        manager = plugins.PluginManager(PLUGIN_ROOTS)
        if manager.package_dir("swift-recover") is None:
            message = "plugin checkout not found: swift-recover (set BN_EXTENSIONS_PATH)"
            if REQUIRE_PLUGINS:
                pytest.fail(message)
            pytest.skip(message)
        settings = dict(extension_paths=PLUGIN_ROOTS, allowed_roots=(FIXTURES_DIR, str(tmp_path)),
                        include_timing=False)
        settings.update(overrides)
        config = Config(**settings)
        plugins.configure(config.extension_paths)
        return Registry(adapter.TOOLS, config)

    return build


@pytest.fixture
def elf_path(tmp_path) -> str:
    assert hashlib.sha256(SWIFT_ELF).hexdigest() == SWIFT_ELF_SHA256
    return write(tmp_path, "hello.so", SWIFT_ELF)


@pytest.fixture
def macho_path(tmp_path) -> str:
    assert hashlib.sha256(SWIFT_MACHO).hexdigest() == SWIFT_MACHO_SHA256
    return write(tmp_path, "hello.macho", SWIFT_MACHO)


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def code(result) -> str:
    assert result["ok"] is False and result["data"] is None
    return result["error"]["code"]


def stand_in_recover(monkeypatch, analyze):
    """Replace core.recover.analyze (the rest of the core stays real) to reach defensive branches."""
    real_import = plugins.import_core
    real = real_import("swift-recover", "swift_recover", "recover")

    def fake(plugin_id, pkg, module=""):
        if module == "recover":
            return SimpleNamespace(RecoverOptions=real.RecoverOptions, analyze=analyze)
        return real_import(plugin_id, pkg, module)

    monkeypatch.setattr(plugins, "import_core", fake)
    return real


# ---------------------------------------------------------------------------
# the specs and the manifest
# ---------------------------------------------------------------------------


def test_tool_specs_are_valid_and_documented():
    assert [spec.name for spec in adapter.TOOLS] == TOOL_NAMES
    for spec in adapter.TOOLS:
        assert isinstance(spec, ToolSpec) and spec.plugin == "swift-recover" and len(spec.name) <= 63
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) >= set(spec.data_schema.get("properties", {}))
        assert spec.input_schema["additionalProperties"] is False
        for argument in spec.input_schema["properties"].values():
            assert argument["description"].strip()
        expected = NONE if spec.name == LOCATE else RAW_BYTES
        assert spec.requirement == expected
        assert spec.bn_sources == ()
        if expected == RAW_BYTES:
            assert "path" in spec.input_schema["required"]
    assert adapter.PLUGIN_ID == "swift-recover" and adapter.PACKAGE == plugins.KNOWN_PLUGINS["swift-recover"]


def test_manifest_fragment_lists_exactly_the_tools():
    path = os.path.join(os.path.dirname(adapter.__file__), "..", "manifest", "swift-recover.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    fragment = validate_fragment(json.loads(raw.decode("utf-8")), "swift-recover.json")
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in adapter.TOOLS}
    assert fragment["source"] == {"repo": "y637F9QQ2x/swift-recover", "ref": "1.0.1"}


def test_missing_plugin_still_lists_the_tools(tmp_path):
    plugins.configure(())
    registry = Registry(adapter.TOOLS, Config(allowed_roots=(str(tmp_path),), include_timing=False))
    path = write(tmp_path, "hello.so", SWIFT_ELF)
    for name in (RECOVER, REPORT):
        assert registry.get(name) is not None
        assert code(registry.dispatch(name, {"path": path})) == "plugin_unavailable", name
    assert registry.get(LOCATE) is not None
    sections = {"sections": [{"name": "__swift5_types", "start": "0x1000", "end": "0x1010"}]}
    assert code(registry.dispatch(LOCATE, sections)) == "plugin_unavailable"


# ---------------------------------------------------------------------------
# recover: conformance runs on the bundled binaries
# ---------------------------------------------------------------------------


def _by_name(data):
    return {item["name"]: item for item in data["types"]["items"]}


def test_recover_an_elf(swift_registry, elf_path):
    result = swift_registry().dispatch(RECOVER, {"path": elf_path, "limit": 1000})
    data = ok(result)
    assert data["file"] == {"name": "hello.so", "size": len(SWIFT_ELF), "format": "elf"}
    assert data["is_swift"] is True and data["ptrsize"] == 8 and data["big_endian"] is False
    assert data["legacy"] == []
    assert data["counts"] == {"types": 12, "structs": 7, "classes": 3, "enums": 2, "fields": 20,
                              "static_layouts": 10, "protocols": 1, "conformances": 6,
                              "associated_type_descriptors": 2, "field_descriptors": 13,
                              "other_field_descriptors": 1, "modules": 1, "extensions": 1,
                              "external_type_records": 1, "references": 177, "warnings": 0}
    types = _by_name(data)
    assert data["types"]["total"] == 12 and set(types) >= {"main.Point", "main.Dog", "main.Box"}
    point = types["main.Point"]
    assert point["kind"] == "struct" and point["layout"] == {"metadata": point["layout"]["metadata"], "size": 16,
                                                             "kind": "struct"} and point["layout_reason"] is None
    assert [f["name"] for f in point["fields"]] == ["x", "y"] and point["fields"][1]["offset"] == 8
    assert point["fields"][0]["var"] is True
    assert {"protocol_name": "Swift.Equatable", "type_kind": "direct type descriptor"}.items() <= \
        point["conformances"][0].items()
    assert types["main.Box"]["layout"] is None and "generic" in types["main.Box"]["layout_reason"]
    assert types["main.Resilient"]["layout"] is None and "runtime" in types["main.Resilient"]["layout_reason"]
    assert types["main.Dog"]["kind"] == "class" and types["main.Dog"]["superclass"] == "main.Animal"
    direction = types["main.Direction"]
    assert direction["kind"] == "enum" and direction["fields_total"] == 4
    # protocols, conformances of other types, orphan field descriptors
    assert data["protocols"] == [{"address": data["protocols"][0]["address"], "name": "main.Container",
                                  "num_requirements": 2, "associated_types": ["Item"]}]
    other_kinds = {row["type_kind"] for row in data["conformances"]}
    assert other_kinds >= {"ObjC class name", "indirect ObjC class", "indirect type descriptor"}
    assert len(data["other_field_descriptors"]) == 1
    assert data["other_field_descriptors"][0]["name"] == "CGPoint"
    assert result["meta"]["inputs"][0]["sha256"] == SWIFT_ELF_SHA256


def test_recover_a_macho_with_objc_layouts(swift_registry, macho_path):
    data = ok(swift_registry().dispatch(RECOVER, {"path": macho_path, "limit": 1000}))
    assert data["file"]["format"] == "mach-o" and data["is_swift"] is True
    assert data["counts"]["types"] == 12 and data["counts"]["static_layouts"] == 10
    types = _by_name(data)
    assert types["main.Dog"]["kind"] == "class" and types["main.Dog"]["layout"]["kind"] == "class"


def test_recover_pages_and_filters(swift_registry, elf_path):
    registry = swift_registry()
    first = registry.dispatch(RECOVER, {"path": elf_path, "limit": 5})
    page = ok(first)["types"]
    assert page["returned"] == 5 and page["total"] == 12 and page["next_offset"] == 5
    assert first["meta"]["truncated"] is True
    classes = ok(registry.dispatch(RECOVER, {"path": elf_path, "kind": "class", "limit": 1000}))["types"]
    assert classes["total"] == 3 and all(item["kind"] == "class" for item in classes["items"])
    named = ok(registry.dispatch(RECOVER, {"path": elf_path, "name_contains": "main.Point"}))["types"]
    assert [item["name"] for item in named["items"]] == ["main.Point"]


def test_recover_cuts_per_type_member_lists(swift_registry, elf_path, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_MEMBERS", 1)
    result = swift_registry().dispatch(RECOVER, {"path": elf_path, "name_contains": "main.Point", "kind": "struct"})
    point = ok(result)["types"]["items"][0]
    assert point["fields_total"] == 2 and len(point["fields"]) == 1
    assert result["meta"]["truncated"] is True and any("*_total" in item for item in result["warnings"])


# ---------------------------------------------------------------------------
# report
# ---------------------------------------------------------------------------


def test_report_text_and_markdown(swift_registry, elf_path):
    registry = swift_registry()
    text = ok(registry.dispatch(REPORT, {"path": elf_path}))
    assert text["file"]["format"] == "elf" and text["truncated"] is False
    assert "12 Swift types" in text["summary"]
    assert "main.Point" in text["dump"] and "main.Container" in text["dump"]
    markdown = ok(registry.dispatch(REPORT, {"path": elf_path, "format": "markdown"}))
    assert markdown["dump"].startswith("# Swift metadata")


def test_report_caps_a_huge_dump(swift_registry, elf_path, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_DUMP_CHARS", 32)
    result = swift_registry().dispatch(REPORT, {"path": elf_path})
    data = ok(result)
    assert data["truncated"] is True and len(data["dump"]) == 32
    assert result["meta"]["truncated"] is True


# ---------------------------------------------------------------------------
# locate_sections (none)
# ---------------------------------------------------------------------------


def test_locate_sections_macho_and_legacy(swift_registry):
    sections = [
        {"name": "__TEXT,__swift5_types", "start": "0x1000", "end": "0x1010"},
        {"name": "__swift5_fieldmd", "start": "0x1010", "end": "0x1030"},
        {"name": "__swift3_types", "start": "0x2000", "end": "0x2004"},
        {"name": "__text", "start": "0x500", "end": "0x1000"},
    ]
    data = ok(swift_registry().dispatch(LOCATE, {"sections": sections}))
    assert data["format"] == "mach-o"
    assert data["ranges"]["types"] == [["0x1000", "0x1010"]]
    assert data["ranges"]["fieldmd"] == [["0x1010", "0x1030"]]
    assert data["ranges"]["typeref"] == []
    assert data["legacy"] == ["__swift3_types"]


def test_locate_sections_elf_start_stop_fallback(swift_registry):
    sections = [{"name": ".text", "start": "0x400", "end": "0x1000"}]
    symbols = [{"name": "__start_swift5_fieldmd", "address": "0x4000"},
               {"name": "__stop_swift5_fieldmd", "address": "0x4040"}]
    data = ok(swift_registry().dispatch(LOCATE, {"sections": sections, "symbols": symbols}))
    assert data["format"] == "elf" and data["ranges"]["fieldmd"] == [["0x4000", "0x4040"]]


def test_locate_sections_no_swift_sections(swift_registry):
    data = ok(swift_registry().dispatch(LOCATE, {"sections": [{"name": ".data", "start": "0x0", "end": "0x8"}]}))
    assert data["format"] is None and all(data["ranges"][key] == [] for key in data["ranges"])


def test_locate_sections_warns_on_a_bad_range(swift_registry):
    sections = [{"name": "swift5_fieldmd", "start": "0x2000", "end": "0x1000"}]
    result = swift_registry().dispatch(LOCATE, {"sections": sections})
    data = ok(result)
    assert data["ranges"]["fieldmd"] == [] and data["warnings"]


# ---------------------------------------------------------------------------
# unsupported inputs and broken containers
# ---------------------------------------------------------------------------


def test_pe_and_raw_and_empty_are_unsupported(swift_registry, tmp_path):
    registry = swift_registry()
    assert code(registry.dispatch(RECOVER, {"path": TINY_PE})) == "unsupported_binary"
    raw = write(tmp_path, "blob.bin", bytes(range(256)) * 4)
    assert code(registry.dispatch(RECOVER, {"path": raw})) == "unsupported_binary"
    empty = write(tmp_path, "empty.bin", b"")
    result = registry.dispatch(REPORT, {"path": empty})
    assert code(result) == "unsupported_binary" and "is empty" in result["error"]["message"]


def test_a_broken_elf_is_analysis_failed(swift_registry, tmp_path):
    path = write(tmp_path, "trunc.so", b"\x7fELF\x02\x01\x01" + bytes(9))
    result = swift_registry().dispatch(RECOVER, {"path": path})
    assert code(result) == "analysis_failed" and "headers cannot be parsed" in result["error"]["message"]


def test_bad_arguments_are_rejected_by_the_schema(swift_registry, elf_path):
    registry = swift_registry()
    assert code(registry.dispatch(RECOVER, {"path": elf_path, "kind": "Struct"})) == "invalid_input"
    assert code(registry.dispatch(RECOVER, {"path": elf_path, "limit": 0})) == "invalid_input"
    assert code(registry.dispatch(REPORT, {"path": elf_path, "format": "html"})) == "invalid_input"
    assert code(registry.dispatch(LOCATE, {"sections": []})) == "invalid_input"


# ---------------------------------------------------------------------------
# defensive branches (stand-in core)
# ---------------------------------------------------------------------------


def test_core_cancellation_becomes_a_timeout(swift_registry, elf_path, monkeypatch):
    registry = swift_registry()
    errors = plugins.import_core("swift-recover", "swift_recover", "errors")

    def analyze(image, sections, *, objc_interop=None, options=None, should_cancel=None, progress=None):
        while not should_cancel():
            time.sleep(0.01)
        raise errors.AnalysisCancelled("analysis cancelled")

    stand_in_recover(monkeypatch, analyze)
    result = registry.dispatch(RECOVER, {"path": elf_path}, deadline=time.monotonic() + 0.3)
    assert code(result) == "timeout"


def test_a_core_parse_error_becomes_analysis_failed(swift_registry, elf_path, monkeypatch):
    registry = swift_registry()
    errors = plugins.import_core("swift-recover", "swift_recover", "errors")

    def analyze(image, sections, **kwargs):
        raise errors.ParseError("truncated type descriptor", 0x40)

    stand_in_recover(monkeypatch, analyze)
    result = registry.dispatch(RECOVER, {"path": elf_path})
    assert code(result) == "analysis_failed" and "truncated type descriptor (at 0x40)" in result["error"]["message"]


def test_an_unexpected_core_exception_becomes_analysis_failed(swift_registry, elf_path, monkeypatch):
    registry = swift_registry()

    def analyze(image, sections, **kwargs):
        raise IndexError("index out of range")

    stand_in_recover(monkeypatch, analyze)
    result = registry.dispatch(REPORT, {"path": elf_path})
    assert code(result) == "analysis_failed" and "could not be decoded" in result["error"]["message"]


def test_a_report_core_defect_becomes_analysis_failed(swift_registry, elf_path, monkeypatch):
    registry = swift_registry()
    real_import = plugins.import_core
    real_report = real_import("swift-recover", "swift_recover", "report")

    def boom(*args, **kwargs):
        raise OverflowError("int too big to convert")

    def fake(plugin_id, pkg, module=""):
        if module == "report":
            return SimpleNamespace(type_dump=boom, markdown_report=boom)
        return real_import(plugin_id, pkg, module)

    assert real_report is not None
    monkeypatch.setattr(plugins, "import_core", fake)
    result = registry.dispatch(REPORT, {"path": elf_path})
    assert code(result) == "analysis_failed" and "could not be built" in result["error"]["message"]


# ---------------------------------------------------------------------------
# 32-bit containers and fat Mach-O
# ---------------------------------------------------------------------------


def test_recover_a_32bit_elf(swift_registry, tmp_path):
    assert hashlib.sha256(SWIFT_ELF32).hexdigest() == SWIFT_ELF32_SHA256
    path = write(tmp_path, "hello32.so", SWIFT_ELF32)
    data = ok(swift_registry().dispatch(RECOVER, {"path": path, "limit": 1000}))
    assert data["ptrsize"] == 4 and data["file"]["format"] == "elf"
    assert data["counts"]["types"] == 12 and data["counts"]["static_layouts"] == 10


def test_recover_a_32bit_macho(swift_registry, tmp_path):
    assert hashlib.sha256(SWIFT_MACHO32).hexdigest() == SWIFT_MACHO32_SHA256
    path = write(tmp_path, "hello32.macho", SWIFT_MACHO32)
    data = ok(swift_registry().dispatch(REPORT, {"path": path}))
    assert data["file"]["format"] == "mach-o" and "12 Swift types" in data["summary"]


def test_a_fat_macho_is_unsupported(swift_registry, tmp_path):
    fat = b"\xca\xfe\xba\xbe" + (2).to_bytes(4, "big") + bytes(40)
    path = write(tmp_path, "universal", fat)
    result = swift_registry().dispatch(RECOVER, {"path": path})
    assert code(result) == "unsupported_binary" and "fat" in result["error"]["message"]


def test_recover_reports_the_type_cap(swift_registry, elf_path):
    result = swift_registry().dispatch(RECOVER, {"path": elf_path, "max_types": 1})
    assert ok(result)["types"]["total"] == 1 and result["meta"]["truncated"] is True
    assert any("max_types=1" in warning for warning in result["warnings"])
    assert any("more than 1" in warning for warning in result["warnings"])


# ---------------------------------------------------------------------------
# malformed and segmentless containers
# ---------------------------------------------------------------------------


def _elf64_header(phnum: int = 0, phoff: int = 64) -> bytes:
    eh = bytearray(64)
    eh[0:4] = b"\x7fELF"
    eh[4], eh[5], eh[6] = 2, 1, 1
    eh[16:18] = (3).to_bytes(2, "little")  # ET_DYN
    eh[18:20] = (0x3E).to_bytes(2, "little")
    eh[20:24] = (1).to_bytes(4, "little")
    eh[32:40] = phoff.to_bytes(8, "little")  # e_phoff
    eh[52:54] = (64).to_bytes(2, "little")   # e_ehsize
    eh[54:56] = (56).to_bytes(2, "little")   # e_phentsize
    eh[56:58] = phnum.to_bytes(2, "little")  # e_phnum
    eh[58:60] = (64).to_bytes(2, "little")   # e_shentsize
    return bytes(eh)


def test_a_segmentless_elf_has_nothing_to_map(swift_registry, tmp_path):
    path = write(tmp_path, "nolod.so", _elf64_header(phnum=0))
    result = swift_registry().dispatch(RECOVER, {"path": path})
    assert code(result) == "analysis_failed" and "no loadable" in result["error"]["message"]


def test_an_elf_program_header_past_the_end_is_analysis_failed(swift_registry, tmp_path):
    # e_phnum says there is a program header, but it lies at the end of the 64-byte file
    path = write(tmp_path, "oob.so", _elf64_header(phnum=1, phoff=64))
    result = swift_registry().dispatch(RECOVER, {"path": path})
    assert code(result) == "analysis_failed" and "headers cannot be parsed" in result["error"]["message"]


def _macho64(ncmds: int, sizeofcmds: int, commands: bytes = b"") -> bytes:
    header = bytearray(32)
    header[0:4] = b"\xcf\xfa\xed\xfe"
    header[4:8] = (0x01000007).to_bytes(4, "little")
    header[8:12] = (3).to_bytes(4, "little")
    header[12:16] = (2).to_bytes(4, "little")
    header[16:20] = ncmds.to_bytes(4, "little")
    header[20:24] = sizeofcmds.to_bytes(4, "little")
    return bytes(header) + commands


def test_a_segmentless_macho_has_nothing_to_map(swift_registry, tmp_path):
    path = write(tmp_path, "nolod.macho", _macho64(2, 0))  # ncmds set, but no command bytes follow
    result = swift_registry().dispatch(RECOVER, {"path": path})
    assert code(result) == "analysis_failed" and "no loadable" in result["error"]["message"]


def test_an_empty_macho_segment_maps_nothing(swift_registry, tmp_path):
    cmd = bytearray(72)
    cmd[0:4] = (0x19).to_bytes(4, "little")  # LC_SEGMENT_64
    cmd[4:8] = (72).to_bytes(4, "little")    # cmdsize, filesize/nsects stay 0 (empty segment)
    path = write(tmp_path, "empty.macho", _macho64(1, 72, bytes(cmd)))
    result = swift_registry().dispatch(RECOVER, {"path": path})
    assert code(result) == "analysis_failed" and "no loadable" in result["error"]["message"]


def test_a_macho_with_a_zero_size_command_stops(swift_registry, tmp_path):
    cmd = (0x19).to_bytes(4, "little") + (0).to_bytes(4, "little")  # cmdsize 0 -> the walk stops
    path = write(tmp_path, "badcmd.macho", _macho64(1, 8, cmd))
    result = swift_registry().dispatch(RECOVER, {"path": path})
    assert code(result) == "analysis_failed" and "no loadable" in result["error"]["message"]


def test_a_short_macho_is_analysis_failed(swift_registry, tmp_path):
    path = write(tmp_path, "short.macho", b"\xcf\xfa\xed\xfe" + bytes(8))  # a Mach-O magic, but too short
    result = swift_registry().dispatch(RECOVER, {"path": path})
    assert code(result) == "analysis_failed" and "headers cannot be parsed" in result["error"]["message"]


def test_an_elf_of_unknown_class_is_analysis_failed(swift_registry, tmp_path):
    header = bytearray(_elf64_header(phnum=0))
    header[4] = 5  # EI_CLASS is neither 32- nor 64-bit
    path = write(tmp_path, "weird.so", bytes(header))
    result = swift_registry().dispatch(RECOVER, {"path": path})
    assert code(result) == "analysis_failed" and "headers cannot be parsed" in result["error"]["message"]


def test_an_elf_load_segment_past_the_end_maps_nothing(swift_registry, tmp_path):
    header = bytearray(_elf64_header(phnum=1, phoff=64))
    phdr = bytearray(56)
    phdr[0:4] = (1).to_bytes(4, "little")       # PT_LOAD
    phdr[8:16] = (1 << 20).to_bytes(8, "little")  # p_offset far past the end
    phdr[32:40] = (16).to_bytes(8, "little")    # p_filesz
    path = write(tmp_path, "oobseg.so", bytes(header) + bytes(phdr))
    result = swift_registry().dispatch(RECOVER, {"path": path})
    assert code(result) == "analysis_failed" and "no loadable" in result["error"]["message"]


def test_an_elf_skips_non_load_program_headers(swift_registry, tmp_path):
    header = bytearray(_elf64_header(phnum=1, phoff=64))
    path = write(tmp_path, "null.so", bytes(header) + bytes(56))  # a PT_NULL (p_type 0) program header
    result = swift_registry().dispatch(RECOVER, {"path": path})
    assert code(result) == "analysis_failed" and "no loadable" in result["error"]["message"]


def _blank_elf() -> bytes:
    """A valid ELF with one PT_LOAD segment of zeros and no section headers: no Swift metadata."""
    header = bytearray(_elf64_header(phnum=1, phoff=64))
    phdr = bytearray(56)
    phdr[0:4] = (1).to_bytes(4, "little")        # PT_LOAD
    phdr[8:16] = (120).to_bytes(8, "little")     # p_offset (after the header and this phdr)
    phdr[16:24] = (0x1000).to_bytes(8, "little")  # p_vaddr
    phdr[32:40] = (16).to_bytes(8, "little")     # p_filesz
    return bytes(header) + bytes(phdr) + bytes(16)


def test_a_non_swift_binary_is_an_honest_negative(swift_registry, tmp_path):
    path = write(tmp_path, "plain.so", _blank_elf())
    registry = swift_registry()
    recovered = registry.dispatch(RECOVER, {"path": path})
    data = ok(recovered)
    assert data["is_swift"] is False and data["types"]["total"] == 0 and data["counts"]["types"] == 0
    assert any("not a Swift binary" in warning for warning in recovered["warnings"])
    report = registry.dispatch(REPORT, {"path": path})
    rdata = ok(report)
    assert "No Swift 5 reflection metadata" in rdata["summary"]
    assert any("no Swift 5 reflection metadata" in warning for warning in report["warnings"])


def test_report_cancellation_becomes_a_timeout(swift_registry, elf_path, monkeypatch):
    registry = swift_registry()
    real_import = plugins.import_core
    real_report = real_import("swift-recover", "swift_recover", "report")

    def type_dump(analysis, tick=None, **kwargs):
        while True:
            if tick is not None:
                tick()
            time.sleep(0.01)

    def fake(plugin_id, pkg, module=""):
        if module == "report":
            return SimpleNamespace(type_dump=type_dump, markdown_report=type_dump)
        return real_import(plugin_id, pkg, module)

    assert real_report is not None
    monkeypatch.setattr(plugins, "import_core", fake)
    result = registry.dispatch(REPORT, {"path": elf_path}, deadline=time.monotonic() + 0.3)
    assert code(result) == "timeout"
