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
import struct
import time
import zlib
from types import SimpleNamespace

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

#: The same six fixture classes as moc revision 13 (Qt 6.9) would place them for a Linux i686 build (the
#: ``qt693-elf-i686`` target of the plugin's ``tests/synthfixtures.py``), wrapped in a minimal ELF32 shared
#: object (one PT_LOAD per generated region). It drives the 32-bit container path; pointers are four bytes.
QT_ELF32_SHA256 = "2b217afe8b24c1ac7ef1a49b87f4449ad5d9e083e8237fb4eedfed21c10f9e92"
QT_ELF32 = zlib.decompress(base64.b64decode("""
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
"""))


def _elf_regions(blob):
    """Parse the PT_LOAD segments of an ELF produced by this module into ``(vaddr, data, r, w, x)`` tuples."""
    is64 = blob[4] == 2
    if is64:
        e_phoff, phentsize, phnum = struct.unpack_from("<Q", blob, 0x20)[0], blob[0x36], blob[0x38]
    else:
        e_phoff, phentsize, phnum = struct.unpack_from("<I", blob, 0x1C)[0], blob[0x2A], blob[0x2C]
    regions = []
    for index in range(phnum):
        off = e_phoff + index * phentsize
        if is64:
            p_type, p_flags = struct.unpack_from("<II", blob, off)
            p_offset, p_vaddr, _, p_filesz = struct.unpack_from("<QQQQ", blob, off + 8)
        else:
            p_type, p_offset, p_vaddr, _, p_filesz, _, p_flags = struct.unpack_from("<IIIIIII", blob, off)
        if p_type == 1:
            regions.append((p_vaddr, blob[p_offset:p_offset + p_filesz],
                            bool(p_flags & 4), bool(p_flags & 2), bool(p_flags & 1)))
    return regions


def _elf(regions, bits=64, machine=62, phdr_extra=()):
    """An ELF (``bits`` 32 or 64) with one PT_LOAD per region (plus any ``phdr_extra`` raw program headers).

    ``phdr_extra`` items are ``(p_type, p_offset, p_vaddr, p_filesz, p_flags)`` tuples used verbatim, so a
    test can add a non-loadable segment or one whose file range runs past the end of the file.
    """
    is64 = bits == 64
    ehsize, phentsize = (64, 56) if is64 else (52, 32)
    e_phoff = ehsize
    phnum = len(regions) + len(phdr_extra)
    body_off = e_phoff + phnum * phentsize
    offsets, cur = [], body_off
    for _, data, *_rest in regions:
        offsets.append(cur)
        cur += len(data)
    ident = b"\x7fELF" + bytes([1 if bits == 32 else 2, 1, 1]) + bytes(9)
    fmt = "HHIQQQIHHHHHH" if is64 else "HHIIIIIHHHHHH"
    head = ident + struct.pack("<" + fmt, 3, machine, 1, 0, e_phoff, 0, 0, ehsize, phentsize, phnum, 0, 0, 0)
    ph = b""
    for (vaddr, data, r, w, x), off in zip(regions, offsets):
        flags = (4 if r else 0) | (2 if w else 0) | (1 if x else 0)
        ph += struct.pack("<IIQQQQQQ", 1, flags, off, vaddr, 0, len(data), 0, 0) if is64 else \
            struct.pack("<IIIIIIII", 1, off, vaddr, 0, len(data), 0, flags, 0)
    for p_type, p_offset, p_vaddr, p_filesz, p_flags in phdr_extra:
        ph += struct.pack("<IIQQQQQQ", p_type, p_flags, p_offset, p_vaddr, 0, p_filesz, 0, 0) if is64 else \
            struct.pack("<IIIIIIII", p_type, p_offset, p_vaddr, 0, p_filesz, 0, p_flags, 0)
    return head + ph + b"".join(data for _, data, *_rest in regions)


def _macho(regions, bits=64, cputype=0x01000007):
    """A thin Mach-O (``bits`` 32 or 64, little-endian) with one LC_SEGMENT per region."""
    is64 = bits == 64
    magic = 0xFEEDFACF if is64 else 0xFEEDFACE
    header_size, seg_size, seg_cmd = (32, 72, 0x19) if is64 else (28, 56, 0x01)
    ncmds = len(regions)
    body_off = header_size + ncmds * seg_size
    offsets, cur = [], body_off
    for _, data, *_rest in regions:
        offsets.append(cur)
        cur += len(data)
    header = struct.pack("<IiiIIIII", magic, cputype, 0, 2, ncmds, ncmds * seg_size, 0, 0) if is64 else \
        struct.pack("<IiiIIII", magic, cputype, 0, 2, ncmds, ncmds * seg_size, 0)
    cmds = b""
    for (vaddr, data, r, w, x), off in zip(regions, offsets):
        prot = (1 if r else 0) | (2 if w else 0) | (4 if x else 0)
        name = b"__SEG".ljust(16, b"\0")
        if is64:
            cmds += struct.pack("<II", seg_cmd, seg_size) + name + \
                struct.pack("<QQQQ", vaddr, len(data), off, len(data)) + struct.pack("<IIII", prot, prot, 0, 0)
        else:
            # the adapter reads a 32-bit segment's protection from offset 48 of the command, so set it there
            cmds += struct.pack("<II", seg_cmd, seg_size) + name + \
                struct.pack("<IIII", vaddr, len(data), off, len(data)) + struct.pack("<IIII", prot, prot, prot, 0)
    return header + cmds + b"".join(data for _, data, *_rest in regions)


def _fat(slices, wide=False):
    """A fat (universal) Mach-O wrapping thin ``slices`` (each ``(cputype, bytes)``)."""
    magic = 0xCAFEBABF if wide else 0xCAFEBABE
    entry = 32 if wide else 20
    offsets, off = [], 8 + len(slices) * entry
    for _, body in slices:
        offsets.append(off)
        off += len(body)
    table = b""
    for (cpu, body), start in zip(slices, offsets):
        table += struct.pack(">iiQQII", cpu, 0, start, len(body), 14, 0) if wide else \
            struct.pack(">iiIII", cpu, 0, start, len(body), 14)
    return struct.pack(">II", magic, len(slices)) + table + b"".join(body for _, body in slices)


def _pe(sections, image_base=0x140000000, magic=0x20B, nsections=None, truncate=None):
    """A PE32+ with the given sections (each ``(name, vsize, rva, raw_size, raw_offset, characteristics, data)``).

    ``nsections`` overrides the claimed section count, ``magic`` the optional-header magic and ``truncate``
    cuts the file short, so a test can build a header a loader cannot fully map.
    """
    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    count = len(sections) if nsections is None else nsections
    coff = struct.pack("<HHIIIHH", 0x8664, count, 0, 0, 0, 0xF0, 0x0022)
    optional = struct.pack("<HBBIIIIIQIIHHHHHHIIIIHHQQQQII", magic, 14, 0, 0x200, 0, 0, 0x1000, 0x1000,
                           image_base, 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, 0x2000, 0x200, 0, 3, 0x8160,
                           0x100000, 0x1000, 0x100000, 0x1000, 0, 16) + bytes(16 * 8)
    table = b""
    for (name, vsize, rva, raw_size, raw_offset, chars, _data) in sections:
        table += struct.pack("<8sIIIIIIHHI", name, vsize, rva, raw_size, raw_offset, 0, 0, 0, 0, chars)
    blob = bytearray(bytes(dos) + b"PE\0\0" + coff + optional + table)
    for (name, vsize, rva, raw_size, raw_offset, chars, data) in sections:
        if data:
            if len(blob) < raw_offset:
                blob += bytes(raw_offset - len(blob))
            blob[raw_offset:raw_offset + len(data)] = data
    return bytes(blob) if truncate is None else bytes(blob)[:truncate]


#: The fixture classes delivered through the other container formats (built from the bundled ELF regions).
QT_MACHO = _macho(_elf_regions(QT_ELF), bits=64, cputype=0x01000007)
QT_MACHO32 = _macho(_elf_regions(QT_ELF32), bits=32, cputype=7)
#: Junk bytes for a mappable but metadata-free section (so a mapped-but-empty result stays honest).
JUNK = b"not qt metadata, only padding..." * 4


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


def stand_in_core(monkeypatch, **overrides):
    """Replace named attributes of the ``recover`` and ``report`` cores; the rest of the core stays real.

    ``overrides`` maps ``"<module>.<attribute>"`` to a replacement (for example ``analyze_image=...``), so a
    test can drive the adapter's defensive branches without a crafted binary.  Returns the real recover core.
    """
    real_import = plugins.import_core
    real = {name: real_import("qt-meta", "qt_meta", name) for name in ("recover", "report")}

    def fake(plugin_id, pkg, module=""):
        if module in real:
            attrs = {name: getattr(real[module], name) for name in dir(real[module]) if not name.startswith("__")}
            attrs.update({key.split(".", 1)[1]: value for key, value in overrides.items()
                          if key.split(".", 1)[0] == module})
            return SimpleNamespace(**attrs)
        return real_import(plugin_id, pkg, module)

    monkeypatch.setattr(plugins, "import_core", fake)
    return real["recover"]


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
    # a value that is not a plain integer (a bool, or a corrupt non-numeric field) collapses to 0
    assert adapter._enum_value(True) == 0 and adapter._enum_value(None) == 0 and adapter._enum_value("x") == 0


def test_addr_helper_only_accepts_in_range_integers():
    assert adapter._addr(None) is None
    assert adapter._addr(0x401000) == "0x401000" and adapter._addr(0) == "0x0"
    # out of range, booleans and non-integers are not addresses
    assert adapter._addr(-1) is None and adapter._addr(1 << 64) is None
    assert adapter._addr(True) is None and adapter._addr("0x10") is None


# ---------------------------------------------------------------------------
# the other container formats (Mach-O, fat Mach-O, 32-bit ELF): the same six classes
# ---------------------------------------------------------------------------


@pytest.fixture
def qt_elf32(tmp_path) -> str:
    assert hashlib.sha256(QT_ELF32).hexdigest() == QT_ELF32_SHA256
    return write(tmp_path, "qt32.so", QT_ELF32)


def _counter_of(data):
    page = data["classes"]
    assert [cls["name"] for cls in page["items"]] == CLASS_NAMES and page["total"] == 6
    counter = {cls["name"]: cls for cls in page["items"]}["Counter"]
    assert counter["kind"] == "object" and counter["revision"] == 13
    assert len(counter["constructors"]) == 2 and len(counter["properties"]) == 7
    return counter


def test_recover_from_a_macho(qt_registry, tmp_path):
    # the x86-64 fixture rewrapped as a 64-bit Mach-O: the container mapper feeds the same image to the core
    path = write(tmp_path, "qt.dylib", QT_MACHO)
    data = ok(qt_registry().dispatch(RECOVER, {"path": path}))
    assert data["file"]["format"] == "macho" and data["pointer_size"] == 8 and data["big_endian"] is False
    assert data["counts"] == {"classes": 6, "string_tables": 6, "external_bases": 0, "warnings": 0}
    counter = _counter_of(data)
    assert counter["address"] == COUNTER_RECORD
    assert counter["methods"][0]["name"] == "valueChanged" and counter["methods"][0]["kind"] == "signal"


def test_recover_from_a_32bit_macho(qt_registry, tmp_path):
    # the i686 fixture as a 32-bit Mach-O: four-byte pointers, little-endian, decoded through the thin mapper
    path = write(tmp_path, "qt32.dylib", QT_MACHO32)
    data = ok(qt_registry().dispatch(RECOVER, {"path": path}))
    assert data["file"]["format"] == "macho" and data["pointer_size"] == 4
    _counter_of(data)


def test_recover_from_a_fat_macho(qt_registry, tmp_path):
    # a universal binary with one amd64 slice; the adapter maps the first slice and recovers it
    path = write(tmp_path, "qt.fat", _fat([(0x01000007, QT_MACHO)]))
    data = ok(qt_registry().dispatch(RECOVER, {"path": path}))
    assert data["file"]["format"] == "macho_fat" and data["pointer_size"] == 8
    _counter_of(data)


def test_recover_from_a_wide_fat_macho(qt_registry, tmp_path):
    # the 64-bit fat header variant (cafebabf): the slice offset is a 64-bit field
    path = write(tmp_path, "qt.fat64", _fat([(0x01000007, QT_MACHO)], wide=True))
    data = ok(qt_registry().dispatch(RECOVER, {"path": path}))
    assert data["file"]["format"] == "macho_fat" and data["pointer_size"] == 8
    _counter_of(data)


def test_recover_from_a_32bit_elf(qt_registry, qt_elf32):
    data = ok(qt_registry().dispatch(RECOVER, {"path": qt_elf32}))
    assert data["file"] == {"name": "qt32.so", "size": len(QT_ELF32), "format": "elf"}
    assert data["pointer_size"] == 4 and data["big_endian"] is False
    _counter_of(data)


def test_parse_class_at_on_a_macho(qt_registry, tmp_path):
    path = write(tmp_path, "qt.dylib", QT_MACHO)
    data = ok(qt_registry().dispatch(PARSE, {"path": path, "address": COUNTER_RECORD}))
    assert data["file"]["format"] == "macho" and data["address"] == COUNTER_RECORD
    assert data["class"]["name"] == "Counter" and data["string_table"]["kind"] == "qt6"
    assert "class Counter" in data["declaration"]


# ---------------------------------------------------------------------------
# containers whose headers cannot be mapped degrade to raw bytes at address 0
# ---------------------------------------------------------------------------


def _raw_fallback(result):
    # the loader still reports the container format it sniffed; the raw mapping is an internal fallback
    data = ok(result)
    assert data["counts"]["classes"] == 0 and data["classes"]["items"] == []
    assert any("raw bytes mapped at address 0" in warning for warning in result["warnings"])
    return data


def test_an_elf_with_unmappable_headers_is_read_as_raw(qt_registry, tmp_path):
    # an ELF magic with a header too short to hold a program table: mapped whole at address 0
    path = write(tmp_path, "stub.so", b"\x7fELF" + bytes(20))
    result = qt_registry().dispatch(RECOVER, {"path": path})
    assert _raw_fallback(result)["file"]["format"] == "elf"
    assert any("is 'elf' but its headers could not be mapped" in warning for warning in result["warnings"])


def test_elf_skips_non_loadable_and_out_of_file_segments(qt_registry, tmp_path):
    # a PT_DYNAMIC segment and a PT_LOAD whose file range runs past the file are both ignored; the rest maps
    regions = _elf_regions(QT_ELF)
    extra = [(2, 0, 0x1000, 0x10, 4), (1, 0x999999, 0x7000, 0x50, 4)]
    path = write(tmp_path, "mixed.so", _elf(regions, bits=64, phdr_extra=extra))
    data = ok(qt_registry().dispatch(RECOVER, {"path": path}))
    assert data["file"]["format"] == "elf" and data["counts"]["classes"] == 6


def test_elf_with_no_mappable_segments_is_read_as_raw(qt_registry, tmp_path):
    # the only PT_LOAD points past the end of the file, so nothing maps and the whole file is read raw
    path = write(tmp_path, "empty.so", _elf([], bits=64, phdr_extra=[(1, 0x999999, 0x7000, 0x50, 4)]))
    assert _raw_fallback(qt_registry().dispatch(RECOVER, {"path": path}))


def test_elf_with_a_program_header_count_past_the_file(qt_registry, tmp_path):
    # a corrupt e_phnum claims thousands of program headers; mapping stops at the end of the file, no crash
    blob = bytearray(_elf(_elf_regions(QT_ELF), bits=64))
    struct.pack_into("<H", blob, 0x38, 4000)
    path = write(tmp_path, "over.so", bytes(blob))
    data = ok(qt_registry().dispatch(RECOVER, {"path": path}))
    assert data["file"]["format"] == "elf" and data["counts"]["classes"] == 6


# ---------------------------------------------------------------------------
# PE headers that cannot be parsed or mapped
# ---------------------------------------------------------------------------

GOOD_SECTION = (b".rdata", 0x100, 0x1000, 0x200, 0x400, 0x40000040, JUNK)


def test_pe_with_an_unknown_optional_header_magic_is_read_as_raw(qt_registry, tmp_path):
    path = write(tmp_path, "weird.exe", _pe([GOOD_SECTION], magic=0x1234))
    result = qt_registry().dispatch(RECOVER, {"path": path})
    assert _raw_fallback(result)["file"]["format"] == "pe"
    assert any("is 'pe' but its headers could not be mapped" in warning for warning in result["warnings"])


def test_pe_with_a_truncated_optional_header_is_read_as_raw(qt_registry, tmp_path):
    # the file ends exactly at the optional header, so the magic word cannot be read
    path = write(tmp_path, "cut.exe", _pe([GOOD_SECTION], truncate=0x58))
    assert _raw_fallback(qt_registry().dispatch(RECOVER, {"path": path}))


def test_pe_with_more_sections_than_the_file_holds(qt_registry, tmp_path):
    # NumberOfSections claims 40 but only one entry is present: the mapper takes the one that fits and stops
    path = write(tmp_path, "many.exe", _pe([GOOD_SECTION], nsections=40))
    data = ok(qt_registry().dispatch(RECOVER, {"path": path}))
    assert data["file"]["format"] == "pe" and data["counts"]["classes"] == 0
    assert not any("could not be mapped" in warning for warning in data.get("warnings", []))


def test_pe_with_only_discardable_and_empty_sections_is_read_as_raw(qt_registry, tmp_path):
    discardable = (b".disc", 0x100, 0x1000, 0x200, 0x400, 0x42000040, JUNK)   # IMAGE_SCN_MEM_DISCARDABLE
    beyond_eof = (b".gone", 0x100, 0x2000, 0x200, 0x999999, 0x40000040, b"")   # raw data past the end
    path = write(tmp_path, "disc.exe", _pe([discardable, beyond_eof]))
    assert _raw_fallback(qt_registry().dispatch(RECOVER, {"path": path}))


def test_pe_whose_sections_map_past_the_address_space_is_read_as_raw(qt_registry, tmp_path):
    # an image base near 2**64 pushes every mapped address past the 64-bit limit, so no region is kept
    section = (b".text", 0x100, 0x2000, 0x200, 0x400, 0x40000040, JUNK)
    path = write(tmp_path, "wrap.exe", _pe([section], image_base=0xFFFFFFFFFFFFF000))
    assert _raw_fallback(qt_registry().dispatch(RECOVER, {"path": path}))


# ---------------------------------------------------------------------------
# Mach-O headers that cannot be mapped
# ---------------------------------------------------------------------------


def test_macho_without_a_segment_is_read_as_raw(qt_registry, tmp_path):
    # a single non-segment load command (LC_DATA_IN_CODE): no region maps
    header = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x01000007, 0, 2, 1, 16, 0, 0)
    command = struct.pack("<II", 0x1D, 16) + bytes(8)
    assert _raw_fallback(qt_registry().dispatch(RECOVER, {"path": write(tmp_path, "x.dylib", header + command)}))


def test_macho_with_a_tiny_load_command_is_read_as_raw(qt_registry, tmp_path):
    # a load command smaller than its own header stops the walk, and nothing maps
    header = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x01000007, 0, 2, 1, 4, 0, 0)
    command = struct.pack("<II", 0x19, 4)
    assert _raw_fallback(qt_registry().dispatch(RECOVER, {"path": write(tmp_path, "y.dylib", header + command)}))


def test_fat_macho_pointing_at_non_macho_bytes_is_read_as_raw(qt_registry, tmp_path):
    # a fat header whose only slice offset points at bytes that are not a Mach-O
    fat = struct.pack(">II", 0xCAFEBABE, 1) + struct.pack(">iiIII", 0x01000007, 0, 40, 10, 14) + bytes(40) + \
        b"garbage!!!"
    assert _raw_fallback(qt_registry().dispatch(RECOVER, {"path": write(tmp_path, "z.fat", fat)}))


def test_macho_with_a_command_table_past_the_file_is_read_as_raw(qt_registry, tmp_path):
    # ncmds claims two load commands but only one is present, so the walk stops at the end of the file
    header = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x01000007, 0, 2, 2, 16, 0, 0)
    command = struct.pack("<II", 0x1D, 16) + bytes(8)
    assert _raw_fallback(qt_registry().dispatch(RECOVER, {"path": write(tmp_path, "t.dylib", header + command)}))


def test_macho_with_a_truncated_32bit_segment_is_read_as_raw(qt_registry, tmp_path):
    # a 32-bit segment command whose body runs past the end of the file maps no bytes
    header = struct.pack("<IiiIIII", 0xFEEDFACE, 7, 0, 2, 1, 56, 0)
    command = struct.pack("<II", 0x01, 56) + bytes(24)
    assert _raw_fallback(qt_registry().dispatch(RECOVER, {"path": write(tmp_path, "u.dylib", header + command)}))


def test_a_mapper_that_raises_is_caught_and_the_file_is_read_as_raw(qt_registry, tmp_path, monkeypatch):
    # a container mapper that trips over a hostile header (here forced) is caught, not propagated
    def boom(data):
        raise ValueError("hostile header")

    monkeypatch.setattr(adapter, "_map_pe", boom)
    path = write(tmp_path, "boom.exe", _pe([GOOD_SECTION]))
    result = qt_registry().dispatch(RECOVER, {"path": path})
    assert _raw_fallback(result)["file"]["format"] == "pe"
    assert any("is 'pe' but its headers could not be mapped" in warning for warning in result["warnings"])


# ---------------------------------------------------------------------------
# defensive branches reached with a stand-in core (see go-recover's test_go_recover)
# ---------------------------------------------------------------------------


def test_recover_core_cancellation_becomes_a_timeout(qt_registry, qt_elf, monkeypatch):
    registry = qt_registry()
    errors = plugins.import_core("qt-meta", "qt_meta", "errors")

    def analyze_image(image, *, options, arch, should_cancel, **kwargs):
        while not should_cancel():
            time.sleep(0.01)
        raise errors.AnalysisCancelled("analysis cancelled")

    stand_in_core(monkeypatch, **{"recover.analyze_image": analyze_image})
    result = registry.dispatch(RECOVER, {"path": qt_elf}, deadline=time.monotonic() + 0.3)
    assert code(result) == "timeout"


def test_recover_core_parse_error_becomes_analysis_failed(qt_registry, qt_elf, monkeypatch):
    registry = qt_registry()
    errors = plugins.import_core("qt-meta", "qt_meta", "errors")

    def analyze_image(image, *, options, arch, should_cancel, **kwargs):
        raise errors.ParseError("implausible string table", 0x8100)

    stand_in_core(monkeypatch, **{"recover.analyze_image": analyze_image})
    result = registry.dispatch(RECOVER, {"path": qt_elf})
    assert code(result) == "analysis_failed" and "could not be decoded" in result["error"]["message"]
    assert "implausible string table (at 0x8100)" in result["error"]["message"]


def test_recover_unexpected_core_exception_becomes_analysis_failed(qt_registry, qt_elf, monkeypatch):
    registry = qt_registry()

    def analyze_image(image, *, options, arch, should_cancel, **kwargs):
        raise IndexError("index out of range")

    stand_in_core(monkeypatch, **{"recover.analyze_image": analyze_image})
    result = registry.dispatch(RECOVER, {"path": qt_elf})
    assert code(result) == "analysis_failed" and "qt-meta core failed on it" in result["error"]["message"]
    assert "IndexError" in result["error"]["message"]


def test_recover_caps_external_bases_and_warnings(qt_registry, qt_elf, monkeypatch):
    registry = qt_registry()
    real_recover = plugins.import_core("qt-meta", "qt_meta", "recover")
    real_report = plugins.import_core("qt-meta", "qt_meta", "report")
    bases = tuple(f"Ext{index}" for index in range(adapter.MAX_EXTERNAL_BASES + 5))
    noise = [f"warning {index}" for index in range(adapter.MAX_WARNINGS_DATA + 5)]

    class WideBases:
        external_bases = bases

        def __init__(self, real):
            self._real = real

        def __getattr__(self, name):
            return getattr(self._real, name)

    def analyze_image(image, *, options, arch, should_cancel, **kwargs):
        return WideBases(real_recover.analyze_image(image, options=options, arch=arch, should_cancel=should_cancel))

    def metadata_export(md):
        export = real_report.metadata_export(md._real)
        export["warnings"] = list(noise)
        return export

    stand_in_core(monkeypatch, **{"recover.analyze_image": analyze_image, "report.metadata_export": metadata_export})
    result = registry.dispatch(RECOVER, {"path": qt_elf})
    data = ok(result)
    assert len(data["external_bases"]) == adapter.MAX_EXTERNAL_BASES
    assert data["external_bases"][0] == "Ext0" and data["counts"]["external_bases"] == len(bases)
    assert len(data["warnings"]) == adapter.MAX_WARNINGS_DATA and result["meta"]["truncated"] is True
    assert any("external base names" in warning for warning in result["warnings"])


def test_recover_marks_truncation_when_the_class_cap_is_hit(qt_registry, qt_elf):
    result = qt_registry().dispatch(RECOVER, {"path": qt_elf, "max_classes": 1})
    data = ok(result)
    assert data["counts"]["classes"] == 1 and result["meta"]["truncated"] is True
    assert any("max_classes=1" in warning for warning in result["warnings"])


def test_parse_class_at_core_cancellation_becomes_a_timeout(qt_registry, qt_elf, monkeypatch):
    registry = qt_registry()
    errors = plugins.import_core("qt-meta", "qt_meta", "errors")

    def parse_class_at(image, address, *, layouts, arch, should_cancel, **kwargs):
        while not should_cancel():
            time.sleep(0.01)
        raise errors.AnalysisCancelled("parse cancelled")

    stand_in_core(monkeypatch, **{"recover.parse_class_at": parse_class_at})
    result = registry.dispatch(PARSE, {"path": qt_elf, "address": COUNTER_RECORD}, deadline=time.monotonic() + 0.3)
    assert code(result) == "timeout"


def test_parse_class_at_unexpected_core_exception_becomes_analysis_failed(qt_registry, qt_elf, monkeypatch):
    registry = qt_registry()

    def parse_class_at(image, address, *, layouts, arch, should_cancel, **kwargs):
        raise ValueError("bad struct")

    stand_in_core(monkeypatch, **{"recover.parse_class_at": parse_class_at})
    result = registry.dispatch(PARSE, {"path": qt_elf, "address": COUNTER_RECORD})
    assert code(result) == "analysis_failed" and "decoding the meta object" in result["error"]["message"]
    assert "ValueError" in result["error"]["message"]
