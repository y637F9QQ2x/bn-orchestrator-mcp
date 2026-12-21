"""qt-meta adapter tests (need a qt-meta checkout: see conftest.PLUGIN_ROOTS).

The Qt binary is bundled below as a zlib-compressed, base64-encoded constant. It is synthetic (no compiler
output, no third-party code): the classes of the plugin's own tests/fixtures/fixture.h, laid out as moc
revision 13 (Qt 6.9) and a Linux x86-64 linker would place them by the plugin's test builder
``tests/synthfixtures.py`` (target ``qt693-elf-x86_64``), wrapped in a minimal ELF64 shared object (one
PT_LOAD program header per generated region). The adapter maps that container into memory and recovers the
six classes of fixture.h: fx (a Q_NAMESPACE with a scoped enum), Point and Point3 (gadgets), Display,
fx::Worker and Counter (QObjects). Counter is the richest: signals, slots, invokable methods, two
constructors, seven properties, three enums (one a 64-bit flag) and two Q_CLASSINFO entries.

Because the raw-bytes adapter maps the container without applying dynamic relocations and uses no symbols,
the external base class QObject is reported as an unresolved pointer, and the export's functions and
connections arrays are always empty.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import zlib

import pytest
from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REQUIRE_PLUGINS, TINY_PE

from bn_orchestrator import plugins
from bn_orchestrator.adapters import qt_meta as adapter
from bn_orchestrator.adapters.base import RAW_BYTES, StrictValidator, ToolSpec
from bn_orchestrator.config import Config
from bn_orchestrator.manifest import validate_fragment
from bn_orchestrator.registry import Registry

QT_ELF_SHA256 = "cdca45862da802628653c3f8989194de0cb72184ede71236989420d7a1be2315"
QT_ELF = zlib.decompress(base64.b64decode("""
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
"""))
#: Counter::staticMetaObject in the fixture (from synthfixtures ground truth; only used to drive parse_class_at).
COUNTER_RECORD = "0x8100"
RECOVER = "qt-meta.recover"
PARSE = "qt-meta.parse_class_at"
TOOL_NAMES = [RECOVER, PARSE]
CLASS_NAMES = ["fx", "Point", "Display", "fx::Worker", "Counter", "Point3"]


# ---------------------------------------------------------------------------
# fixtures and helpers
# ---------------------------------------------------------------------------


@pytest.fixture
def qt_registry(tmp_path):
    """A registry of exactly the qt-meta tools over the real plugin checkout (skips without one, fails on CI)."""

    def build(**overrides) -> Registry:
        manager = plugins.PluginManager(PLUGIN_ROOTS)
        if manager.package_dir("qt-meta") is None:
            message = "plugin checkout not found: qt-meta (set BN_EXTENSIONS_PATH)"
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


def write(tmp_path, name: str, data: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


@pytest.fixture
def qt_elf(tmp_path) -> str:
    assert hashlib.sha256(QT_ELF).hexdigest() == QT_ELF_SHA256
    return write(tmp_path, "qt.so", QT_ELF)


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
    assert [spec.name for spec in adapter.TOOLS] == TOOL_NAMES
    for spec in adapter.TOOLS:
        assert isinstance(spec, ToolSpec) and spec.plugin == "qt-meta" and len(spec.name) <= 63
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) >= set(spec.data_schema.get("properties", {}))
        assert spec.input_schema["additionalProperties"] is False and "path" in spec.input_schema["required"]
        for argument in spec.input_schema["properties"].values():
            assert argument["description"].strip()
        assert spec.requirement == RAW_BYTES and spec.bn_sources == ()
    assert adapter.PLUGIN_ID == "qt-meta" and adapter.PACKAGE == plugins.KNOWN_PLUGINS["qt-meta"]


def test_manifest_fragment_lists_exactly_the_tools():
    path = os.path.join(os.path.dirname(adapter.__file__), "..", "manifest", "qt-meta.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    fragment = validate_fragment(json.loads(raw.decode("utf-8")), "qt-meta.json")
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in adapter.TOOLS}
    assert fragment["source"] == {"repo": "y637F9QQ2x/qt-meta", "ref": "1.0.4"}


def test_missing_plugin_still_lists_the_tools(tmp_path):
    plugins.configure(())
    registry = Registry(adapter.TOOLS, Config(allowed_roots=(str(tmp_path),), include_timing=False))
    path = write(tmp_path, "qt.so", QT_ELF)
    assert registry.get(RECOVER) is not None and registry.get(PARSE) is not None
    assert code(registry.dispatch(RECOVER, {"path": path})) == "plugin_unavailable"
    assert code(registry.dispatch(PARSE, {"path": path, "address": COUNTER_RECORD})) == "plugin_unavailable"


# ---------------------------------------------------------------------------
# qt-meta.recover on the bundled Qt ELF (conformance: dispatch enforces the data_schema)
# ---------------------------------------------------------------------------


def test_recover_summarizes_every_class(qt_registry, qt_elf):
    result = qt_registry().dispatch(RECOVER, {"path": qt_elf})
    data = ok(result)
    assert data["pointer_size"] == 8 and data["big_endian"] is False
    assert data["file"] == {"name": "qt.so", "size": len(QT_ELF), "format": "elf"}
    assert data["tool"] == "Qt Metadata Recovery"
    assert data["counts"] == {"classes": 6, "string_tables": 6, "external_bases": 0, "warnings": 0}
    assert data["functions"] == [] and data["connections"] == []
    page = data["classes"]
    assert [cls["name"] for cls in page["items"]] == CLASS_NAMES and page["total"] == 6
    assert len(data["string_tables"]) == 6
    classes = {cls["name"]: cls for cls in page["items"]}
    fx = classes["fx"]
    assert fx["kind"] == "namespace" and fx["layout"] == "qt6" and fx["superclass"]["kind"] == "none"
    assert [enum["name"] for enum in fx["enums"]] == ["Channel"] and fx["enums"][0]["flags"] == ["Scoped"]
    worker = classes["fx::Worker"]
    assert worker["superclass"] == {"name": "Counter", "kind": "internal", "address": COUNTER_RECORD,
                                    "via": "pointer"}
    counter = classes["Counter"]
    assert counter["kind"] == "object" and counter["revision"] == 13 and counter["address"] == COUNTER_RECORD
    assert counter["superclass"]["kind"] == "unknown" and counter["superclass"]["name"] == ""
    assert len(counter["constructors"]) == 2 and len(counter["properties"]) == 7
    assert counter["methods"][0] == {
        "index": 0, "kind": "signal", "access": "public", "name": "valueChanged",
        "signature": "valueChanged(int)", "declaration": "void valueChanged(int newValue)", "return": "void",
        "parameters": [{"type": "int", "name": "newValue"}], "tag": "", "flags": [], "revision": 0,
        "function": None,
    }
    assert counter["class_infos"][0] == {"name": "Author", "value": "qt-meta fixture", "name_index": 1,
                                         "value_index": 2, "clipped": False}
    value = counter["properties"][0]
    assert value["name"] == "value" and value["type"] == {"name": "int", "builtin": True}
    assert value["notify"] == "valueChanged(int)"
    # a 64-bit flag enum: its wide value stays an exact JSON integer here
    wides = next(enum for enum in counter["enums"] if enum["name"] == "Wides")
    assert wides["flags"] == ["Flag", "Scoped", "64Bit"]
    assert {"name": "High", "value": 1 << 40} in wides["keys"]
    # each class names its string table by an index into the page's string_tables
    table = data["string_tables"][counter["tables"]["string_table"]]
    assert table["kind"] == "qt6" and len(table["strings"]) == counter["tables"]["strings"]
    assert result["meta"]["inputs"][0]["sha256"] == QT_ELF_SHA256


def test_recover_pages_the_classes(qt_registry, qt_elf):
    result = qt_registry().dispatch(RECOVER, {"path": qt_elf, "limit": 2})
    page = ok(result)["classes"]
    assert page["returned"] == 2 and page["next_offset"] == 2 and page["total"] == 6
    assert result["meta"]["truncated"] is True
    # only the string tables of this page's classes are returned, and the local indices stay in range
    tables = ok(result)["string_tables"]
    assert len(tables) == 2
    assert all(cls["tables"]["string_table"] < len(tables) for cls in page["items"])
    rest = ok(qt_registry().dispatch(RECOVER, {"path": qt_elf, "offset": 2}))["classes"]
    assert [cls["name"] for cls in rest["items"]] == CLASS_NAMES[2:]


def test_recover_on_a_non_qt_binary_is_an_honest_empty_result(qt_registry):
    result = qt_registry().dispatch(RECOVER, {"path": TINY_PE})
    data = ok(result)
    assert data["counts"]["classes"] == 0 and data["classes"]["items"] == []
    assert data["file"]["format"] == "pe" and data["string_tables"] == []
    assert any("no Qt meta object" in warning for warning in result["warnings"])


# ---------------------------------------------------------------------------
# qt-meta.parse_class_at
# ---------------------------------------------------------------------------


def test_parse_class_at_decodes_one_meta_object(qt_registry, qt_elf):
    result = qt_registry().dispatch(PARSE, {"path": qt_elf, "address": COUNTER_RECORD})
    data = ok(result)
    assert data["address"] == COUNTER_RECORD and data["pointer_size"] == 8
    cls = data["class"]
    assert cls["name"] == "Counter" and cls["kind"] == "object" and cls["layout"] == "qt6"
    assert cls["tables"]["string_table"] == 0
    assert data["string_table"]["kind"] == "qt6"
    assert "class Counter" in data["declaration"]


def test_parse_class_at_honours_the_layouts_argument(qt_registry, qt_elf):
    data = ok(qt_registry().dispatch(PARSE, {"path": qt_elf, "address": COUNTER_RECORD, "layouts": ["qt6"]}))
    assert data["class"]["layout"] == "qt6"
    result = qt_registry().dispatch(PARSE, {"path": qt_elf, "address": COUNTER_RECORD, "layouts": ["qt5"]})
    assert code(result) == "invalid_input" and "no Qt meta object" in result["error"]["message"]


def test_parse_class_at_rejects_an_address_without_a_meta_object(qt_registry, qt_elf):
    result = qt_registry().dispatch(PARSE, {"path": qt_elf, "address": "0x10"})
    assert code(result) == "invalid_input" and "no Qt meta object" in result["error"]["message"]


# ---------------------------------------------------------------------------
# empty, non-container and bad arguments
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", TOOL_NAMES)
def test_empty_file_is_unsupported(qt_registry, tmp_path, name):
    path = write(tmp_path, "empty.bin", b"")
    arguments = {"path": path, "address": COUNTER_RECORD} if name == PARSE else {"path": path}
    result = qt_registry().dispatch(name, arguments)
    assert code(result) == "unsupported_binary" and "is empty" in result["error"]["message"]


def test_a_raw_file_is_mapped_at_address_zero(qt_registry, tmp_path):
    # not an ELF/PE/Mach-O container: the adapter maps the bytes whole at address 0 and warns
    path = write(tmp_path, "dump.bin", bytes(range(256)) * 8)
    result = qt_registry().dispatch(RECOVER, {"path": path})
    data = ok(result)
    assert data["file"]["format"] == "raw" and data["counts"]["classes"] == 0
    assert any("raw bytes mapped at address 0" in warning for warning in result["warnings"])


def test_bad_arguments_are_rejected_by_the_schema(qt_registry, qt_elf):
    registry = qt_registry()
    assert code(registry.dispatch(RECOVER, {"path": qt_elf, "limit": 0})) == "invalid_input"
    assert code(registry.dispatch(RECOVER, {"path": qt_elf, "arch": "ARM 64"})) == "invalid_input"
    assert code(registry.dispatch(PARSE, {"path": qt_elf})) == "invalid_input"
    assert code(registry.dispatch(PARSE, {"path": qt_elf, "address": "0x10", "layouts": ["qt7"]})) == "invalid_input"


# ---------------------------------------------------------------------------
# conformance: every tool's output validates against its data_schema
# ---------------------------------------------------------------------------


def test_each_tool_output_validates_against_its_data_schema(qt_registry, qt_elf):
    registry = qt_registry()
    calls = {RECOVER: {"path": qt_elf}, PARSE: {"path": qt_elf, "address": COUNTER_RECORD}}
    for spec in adapter.TOOLS:
        result = registry.dispatch(spec.name, calls[spec.name])
        data = ok(result)
        StrictValidator(spec.data_schema).validate(data)


def test_enum_value_helper_keeps_wide_values_representable():
    # a 64-bit enum value above 2**53-1 is emitted as a 0x hex string, not an unrepresentable JSON integer
    assert adapter._enum_value(7) == 7 and adapter._enum_value(-3) == -3
    assert adapter._enum_value(1 << 63) == hex(1 << 63)
