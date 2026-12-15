"""ordinal-resolver adapter tests (need an ordinal-resolver checkout: see the plugin_registry fixture).

Every input is synthetic and built here: PE images with import, delay-load import, export and debug
directories, an MSF 7.00 program database, a COFF import library, a module-definition file and map
documents.  The plugin bundles no ordinal maps, so every name a tool reports comes from one of these
inputs; the names in the map documents are invented.  Tests that read real system binaries are gated
behind BN_ORCH_REAL_BINARIES.
"""

from __future__ import annotations

import gzip
import json
import os
import struct
import sys
import time
import uuid

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import ordinal_resolver as adapter
from bn_orchestrator.adapters.base import TOOL_NAME_PATTERN, StrictValidator
from bn_orchestrator.manifest import load_fragments
from realbin import requires_real_binaries

PLUGIN = "ordinal-resolver"
TOOL_NAMES = {
    "ordinal-resolver.resolve_imports",
    "ordinal-resolver.resolve_symbols",
    "ordinal-resolver.list_exports",
    "ordinal-resolver.parse_map",
    "ordinal-resolver.resolve_ordinals",
}
GUID = uuid.UUID("12345678-9abc-def0-1122-334455667788")
SECTION_RVA = 0x1000
SECTION_FILE = 0x200


# ---------------------------------------------------------------------------------------------- builders


class Image:
    """A PE image with one read/write section at RVA 0x1000 that holds every table."""

    def __init__(self, *, pe32_plus: bool = True, machine: int = 0x8664, image_base: int = 0x140000000) -> None:
        self.pe32_plus = pe32_plus
        self.machine = machine
        self.image_base = image_base
        self.body = bytearray()
        self.directories = {}

    def put(self, blob: bytes, align: int = 4) -> int:
        self.body += bytes(-len(self.body) % align)
        rva = SECTION_RVA + len(self.body)
        self.body += blob
        return rva

    def patch(self, rva: int, blob: bytes) -> None:
        offset = rva - SECTION_RVA
        self.body[offset:offset + len(blob)] = blob

    def build(self, characteristics: int = 0x0022) -> bytes:
        raw_size = max(0x200, (len(self.body) + 0x1FF) & ~0x1FF)
        virtual_size = max(1, len(self.body))
        dirs = bytearray(16 * 8)
        for index, (rva, size) in self.directories.items():
            struct.pack_into("<II", dirs, 8 * index, rva, size)
        image_size = SECTION_RVA + ((virtual_size + 0xFFF) & ~0xFFF)
        if self.pe32_plus:
            optional = struct.pack("<HBBIIIIIQIIHHHHHHIIIIHHQQQQII", 0x20B, 14, 0, raw_size, 0, 0, SECTION_RVA,
                                   SECTION_RVA, self.image_base, 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, image_size,
                                   0x200, 0, 3, 0x8160, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16) + bytes(dirs)
        else:
            optional = struct.pack("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", 0x10B, 14, 0, raw_size, 0, 0, SECTION_RVA,
                                   SECTION_RVA, SECTION_RVA, self.image_base, 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0,
                                   image_size, 0x200, 0, 3, 0x8140, 0x100000, 0x1000, 0x100000, 0x1000, 0,
                                   16) + bytes(dirs)
        dos = bytearray(0x40)
        dos[0:2] = b"MZ"
        struct.pack_into("<I", dos, 0x3C, 0x40)
        coff = struct.pack("<HHIIIHH", self.machine, 1, 0, 0, 0, len(optional), characteristics)
        section = struct.pack("<8sIIIIIIHHI", b".data", virtual_size, SECTION_RVA, raw_size, SECTION_FILE, 0, 0, 0,
                              0, 0xC0000040)
        headers = bytes(dos) + b"PE\0\0" + coff + optional + section
        headers += bytes(SECTION_FILE - len(headers))
        return headers + bytes(self.body) + bytes(raw_size - len(self.body))


def _thunk(image: Image, item) -> int:
    size = 8 if image.pe32_plus else 4
    if isinstance(item, int):
        return (1 << (8 * size - 1)) | item
    return image.put(struct.pack("<H", 0) + item.encode() + b"\0", 2)


def build_importer(imports, delayed=(), **options) -> bytes:
    """``imports``/``delayed``: ``[(dll name, [ordinal | function name, ...]), ...]``."""
    image = Image(**options)
    fmt = "<Q" if image.pe32_plus else "<I"
    descriptors = []
    for dll, items in imports:
        name_rva = image.put(dll.encode("latin-1") + b"\0", 2)
        values = [_thunk(image, item) for item in items] + [0]
        ilt = image.put(b"".join(struct.pack(fmt, value) for value in values), 8)
        iat = image.put(b"".join(struct.pack(fmt, value) for value in values), 8)
        descriptors.append(struct.pack("<IIIII", ilt, 0, 0, name_rva, iat))
    table = image.put(b"".join(descriptors) + bytes(20))
    image.directories[1] = (table, 20 * (len(descriptors) + 1))
    if delayed:
        entries = []
        for dll, items in delayed:
            name_rva = image.put(dll.encode() + b"\0", 2)
            values = [_thunk(image, item) for item in items] + [0]
            names = image.put(b"".join(struct.pack(fmt, value) for value in values), 8)
            iat = image.put(bytes(len(values) * struct.calcsize(fmt)), 8)
            entries.append(struct.pack("<IIIIIIII", 1, name_rva, 0, iat, names, 0, 0, 0))
        table = image.put(b"".join(entries) + bytes(32))
        image.directories[13] = (table, 32 * (len(entries) + 1))
    return image.build()


def build_dll(*, dll_name="synth.dll", machine=0x8664, pe32_plus=True, codeview=True, guid=GUID, age=1, base=1):
    """synth.dll (base 1): 1 Alpha (+ alias AlphaAlias), 2 ordinal-only code, 3 Gamma -> NTDLL.RtlGamma,
    4 ordinal-only -> USER32.AppendMenuW, 5 ordinal-only -> WS2_32.#23, 6 unused, 7 ordinal-only code."""
    image = Image(pe32_plus=pe32_plus, machine=machine, image_base=0x180000000 if pe32_plus else 0x10000000)
    alpha = image.put(b"\xc3" * 16, 16)
    hidden = image.put(b"\x90\xc3" * 8, 16)
    folded = image.put(b"\xcc\xc3" * 8, 16)
    export = image.put(bytes(40))
    name_rva = image.put(dll_name.encode() + b"\0")
    gamma = image.put(b"NTDLL.RtlGamma\0")
    append = image.put(b"USER32.AppendMenuW\0")
    socket_fw = image.put(b"WS2_32.#23\0")
    functions = [alpha, hidden, gamma, append, socket_fw, 0, folded]
    eat = image.put(b"".join(struct.pack("<I", value) for value in functions))
    names = [("Alpha", 0), ("AlphaAlias", 0), ("Gamma", 2)]
    pointers = [image.put(name.encode() + b"\0") for name, _index in names]
    pointer_table = image.put(b"".join(struct.pack("<I", value) for value in pointers))
    ordinal_table = image.put(b"".join(struct.pack("<H", index) for _name, index in names))
    end = SECTION_RVA + len(image.body)
    image.patch(export, struct.pack("<IIHHIIIIIII", 0, 0x5F000000, 0, 0, name_rva, base, len(functions), len(names),
                                    eat, pointer_table, ordinal_table))
    image.directories[0] = (export, end - export)
    if codeview:
        record = image.put(b"RSDS" + guid.bytes_le + struct.pack("<I", age) + b"synth.pdb\0")
        pointer = record - SECTION_RVA + SECTION_FILE
        debug = image.put(struct.pack("<IIHHIIII", 0, 0, 0, 0, 2, 24 + len(b"synth.pdb\0"), record, pointer))
        image.directories[6] = (debug, 28)
    return image.build(0x2022), {"alpha": alpha, "hidden": hidden, "folded": folded}


def build_msf(streams, block_size=512) -> bytes:
    blocks = [b"", b"", b""]

    def allocate(data):
        indexes = []
        for start in range(0, len(data), block_size):
            indexes.append(len(blocks))
            blocks.append(data[start:start + block_size].ljust(block_size, b"\0"))
        return indexes

    stream_blocks = [allocate(stream) for stream in streams]
    directory = struct.pack("<I", len(streams)) + b"".join(struct.pack("<I", len(s)) for s in streams)
    directory += b"".join(struct.pack(f"<{len(b)}I", *b) for b in stream_blocks)
    directory_blocks = allocate(directory)
    (block_map,) = allocate(struct.pack(f"<{len(directory_blocks)}I", *directory_blocks))
    magic = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"
    blocks[0] = (magic + struct.pack("<IIIIII", block_size, 1, len(blocks), len(directory), 0, block_map)).ljust(
        block_size, b"\0")
    blocks[1] = blocks[2] = bytes(block_size)
    return b"".join(blocks)


def _public(name: str, offset: int) -> bytes:
    body = struct.pack("<IIH", 1, offset, 1) + name.encode() + b"\0"
    body += bytes(-(len(body) + 4) % 4)
    return struct.pack("<HH", len(body) + 2, 0x110E) + body


def build_pdb(rvas, guid=GUID, age=1) -> bytes:
    """A program database whose publics name synth.dll's ordinal-only code (one section at RVA 0x1000)."""
    publics = [_public("Alpha", rvas["alpha"] - SECTION_RVA), _public("Hidden", rvas["hidden"] - SECTION_RVA),
               _public("FoldA", rvas["folded"] - SECTION_RVA), _public("FoldB", rvas["folded"] - SECTION_RVA)]
    info = struct.pack("<III", 20000404, 0, age) + guid.bytes_le
    sections = struct.pack("<8sIIIIIIHHI", b".data", 0x1000, SECTION_RVA, 0x200, 0x200, 0, 0, 0, 0, 0)
    slots = [0xFFFF] * 11
    slots[5] = 4
    debug_header = struct.pack("<11H", *slots)
    dbi = bytearray(64)
    struct.pack_into("<iII", dbi, 0, -1, 19990903, age)
    struct.pack_into("<H", dbi, 20, 5)
    struct.pack_into("<i", dbi, 48, len(debug_header))
    streams = [b"", info, b"", bytes(dbi) + debug_header, sections, b"".join(publics) + struct.pack("<HH", 2, 6)]
    return build_msf(streams)


def _member(name: bytes, body: bytes) -> bytes:
    header = (name.ljust(16) + b"0".ljust(12) + b"".ljust(6) + b"".ljust(6) + b"0".ljust(8)
              + str(len(body)).encode().ljust(10) + b"`\n")
    return header + body + (b"\n" if len(body) % 2 else b"")


def _short_import(machine: int, symbol: str, dll: str, ordinal: int, name_type: int) -> bytes:
    strings = symbol.encode() + b"\0" + dll.encode() + b"\0"
    return struct.pack("<HHHHIIHH", 0, 0xFFFF, 0, machine, 0, len(strings), ordinal, name_type << 2) + strings


def build_import_library() -> bytes:
    return b"!<arch>\n" + b"".join([
        _member(b"contoso.dll/", _short_import(0x8664, "ContosoInit", "contoso.dll", 7, 0)),
        _member(b"contoso.dll/", _short_import(0x8664, "ContosoByName", "contoso.dll", 3, 1)),
        _member(b"contoso.dll/", _short_import(0x014C, "_ContosoInit@4", "contoso.dll", 7, 0)),
    ])


MAP_DOCUMENT = {
    "format": "ordinal-resolver-map",
    "version": 1,
    "source": "synthetic test map",
    "tables": [
        {"module": "contoso", "arch": "any", "ordinals": {"7": "ContosoInit"}, "candidates": {"8": ["FoldX", "FoldY"]}},
        {"module": "ws2_32", "arch": "x64", "ordinals": {"23": "socket_from_map"}},
    ],
}
DEF_TEXT = b"LIBRARY contoso\nEXPORTS\n  ContosoInit @7\n  ContosoHidden @9 NONAME\n  NotByOrdinal\n"
#: A synthetic map for the modules APP_IMPORTS imports from Windows DLLs (invented names: no real map data).
WINSOCK_MAP = {
    "format": "ordinal-resolver-map",
    "version": 1,
    "source": "synthetic winsock test map",
    "tables": [
        {"module": "ws2_32", "arch": "any", "ordinals": {"3": "SynthClose", "23": "SynthSocket", "115": "SynthStartup"},
         "candidates": {"30": ["SynthFoldA", "SynthFoldB"]}},
        {"module": "ws2_32", "arch": "x86", "ordinals": {"23": "SynthSocket32"}},
        {"module": "ws2_32", "arch": "x64", "ordinals": {"23": "SynthSocket64"}},
        {"module": "oleaut32", "arch": "any", "ordinals": {"2": "SynthAllocString"}},
    ],
}
#: MAP_DOCUMENT plus a name for synth.dll's ordinal 1 that disagrees with the DLL's own export (Alpha).
CONFLICTING_MAP = dict(MAP_DOCUMENT, tables=MAP_DOCUMENT["tables"] + [
    {"module": "synth", "arch": "any", "ordinals": {"1": "MapAlpha"}}])

APP_IMPORTS = [
    ("WS2_32.dll", [23, 115, 60000, "bind"]),
    ("contoso.dll", [7, 8]),
    ("synth.dll", [1, 2, 5]),
    ("\x01bad.dll", [9]),
]
APP_DELAYED = [("OLEAUT32.dll", [2])]


def write(tmp_path, name: str, data: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


@pytest.fixture
def registry_or(plugin_registry):
    return plugin_registry(PLUGIN)


@pytest.fixture
def app(tmp_path):
    return write(tmp_path, "app.exe", build_importer(APP_IMPORTS, APP_DELAYED))


@pytest.fixture
def dll(tmp_path):
    data, rvas = build_dll()
    return write(tmp_path, "synth.dll", data), rvas


@pytest.fixture
def winsock_map(tmp_path):
    return write(tmp_path, "winsock.json", json.dumps(WINSOCK_MAP).encode())


def call(registry, tool: str, **arguments):
    return registry.dispatch(f"ordinal-resolver.{tool}", arguments)


def by_placeholder(result):
    return {row["placeholder"]: row for row in result["data"]["imports"]["items"]}


# ---------------------------------------------------------------------------------------------- tool specs


def test_tool_specs_are_valid_and_match_the_manifest():
    assert {spec.name for spec in adapter.TOOLS} == TOOL_NAMES
    for spec in adapter.TOOLS:
        assert TOOL_NAME_PATTERN.match(spec.name) and len(spec.name) <= 40
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) >= set(spec.data_schema.get("properties", {}))
        assert spec.input_schema["additionalProperties"] is False
        for argument, schema in spec.input_schema["properties"].items():
            assert schema["description"].strip(), argument
    requirements = {spec.name: spec.requirement for spec in adapter.TOOLS}
    assert requirements == {
        "ordinal-resolver.resolve_imports": "raw_bytes",
        "ordinal-resolver.resolve_symbols": "bn_analysis",
        "ordinal-resolver.list_exports": "raw_bytes",
        "ordinal-resolver.parse_map": "raw_bytes",
        "ordinal-resolver.resolve_ordinals": "raw_bytes",  # no bundled maps: it reads the map source it is given
    }
    fragment = next(item for item in load_fragments() if item["plugin_id"] == PLUGIN)
    assert fragment["package"] == adapter.PACKAGE == plugins.KNOWN_PLUGINS[PLUGIN]
    listed = {(t["name"], t["requirement"], tuple(t["bn_sources"])) for t in fragment["tools"]}
    assert listed == {(s.name, s.requirement, s.bn_sources) for s in adapter.TOOLS}


def test_missing_plugin_still_lists_the_tools(registry, app, winsock_map):
    for name in TOOL_NAMES:
        assert registry.get(name) is not None
    result = registry.dispatch("ordinal-resolver.resolve_imports", {"path": app})
    assert result["ok"] is False and result["error"]["code"] == "plugin_unavailable"
    result = registry.dispatch("ordinal-resolver.resolve_ordinals", {"path": winsock_map, "module": "ws2_32"})
    assert result["error"]["code"] == "plugin_unavailable"


def test_no_tool_offers_bundled_maps():
    """The plugin dropped its bundled maps: no argument may still promise them."""
    for spec in adapter.TOOLS:
        assert "use_bundled" not in spec.input_schema["properties"], spec.name
        assert "bundled_modules" not in spec.data_schema.get("properties", {}), spec.name
        for schema in spec.input_schema["properties"].values():
            assert "bundled maps" not in schema["description"], spec.name
        assert "bundled maps" not in spec.description and "maps bundled with" not in spec.description, spec.name


def test_the_removed_use_bundled_option_is_refused(registry_or, app):
    result = call(registry_or, "resolve_imports", path=app, use_bundled=True)
    assert result["error"]["code"] == "invalid_input" and "use_bundled" in result["error"]["message"]
    result = call(registry_or, "resolve_symbols", analysis={"imports": []}, use_bundled=False)
    assert result["error"]["code"] == "invalid_input" and "use_bundled" in result["error"]["message"]


# ---------------------------------------------------------------------------------------------- resolve_imports


def test_resolve_imports_without_a_source_names_nothing(registry_or, app):
    """No maps are bundled: the imports by ordinal are listed, and every one stays unresolved (and says why)."""
    result = call(registry_or, "resolve_imports", path=app)
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["image"] == {"machine": "0x8664", "arch": "x64", "pe32_plus": True, "image_base": "0x140000000"}
    assert data["counts"] == {"thunks": 11, "by_ordinal": 10, "by_name": 1, "delayed": 1}
    rows = by_placeholder(result)
    socket = rows["Ordinal_WS2_32_23"]
    assert socket["status"] == "unresolved" and socket["reason"] == "no_map_for_the_module"
    assert socket["fixable"] is True and socket["new_name"] is None and socket["origin"] is None
    assert rows["#9"]["reason"] == "module_unknown" and rows["#9"]["fixable"] is False
    assert data["summary"] == {"resolved": 0, "unresolved": 10, "mismatches": 0,
                               "unresolved_by_reason": {"module_unknown": 1, "no_map_for_the_module": 9}}
    assert data["sources"] == [] and data["conflicts"] == []
    assert all(row["map_entries"] == 0 for row in data["modules"])
    assert any("bundles none" in warning and "dll_path" in warning for warning in result["warnings"])


def test_resolve_imports_with_a_map(registry_or, app, winsock_map):
    result = call(registry_or, "resolve_imports", path=app, map_path=winsock_map)
    assert result["ok"] is True, result["error"]
    data = result["data"]
    rows = by_placeholder(result)
    socket = rows["Ordinal_WS2_32_23"]
    assert socket["status"] == "resolved" and socket["origin"] == "winsock.json"
    assert socket["new_name"] == "SynthSocket64"  # the x64 table wins over the "any" table for an x64 image
    assert socket["module"] == "ws2_32" and socket["ordinal"] == 23 and socket["address"].startswith("0x14000")
    assert rows["Ordinal_WS2_32_115"]["new_name"] == "SynthStartup"
    missing = rows["Ordinal_WS2_32_60000"]
    assert missing["status"] == "unresolved" and missing["reason"] == "ordinal_missing_from_the_map"
    assert missing["fixable"] is True and "not #60000" in missing["detail"]
    assert rows["Ordinal_contoso_7"]["reason"] == "no_map_for_the_module"
    assert rows["#9"]["reason"] == "module_unknown" and rows["#9"]["fixable"] is False
    delayed = rows["Ordinal_OLEAUT32_2"]
    assert delayed["delayed"] is True and delayed["new_name"] == "SynthAllocString"
    assert data["summary"]["resolved"] == 3 and data["summary"]["unresolved"] == 7
    assert data["summary"]["unresolved_by_reason"]["no_map_for_the_module"] == 5
    assert data["sources"] == [{"kind": "map", "name": "winsock.json", "modules": ["oleaut32", "ws2_32"], "arch": None,
                                "relevant_entries": 4, "new_entries": 4, "skipped": None}]
    modules = {row["module"]: row for row in data["modules"]}
    assert modules["ws2_32"]["imports"] == 3 and modules["ws2_32"]["map_entries"] == 3
    assert modules[None]["imports"] == 1
    assert data["conflicts"] == [] and result["meta"]["truncated"] is False
    assert not any("bundles none" in warning for warning in result["warnings"])


def test_resolve_imports_pages_the_rows(registry_or, app):
    result = call(registry_or, "resolve_imports", path=app, limit=2, offset=1)
    page = result["data"]["imports"]
    assert page["returned"] == 2 and page["total"] == 10 and page["next_offset"] == 3
    assert result["meta"]["truncated"] is True


def test_resolve_imports_with_a_dll_and_a_map(registry_or, app, dll, tmp_path):
    dll_path, _rvas = dll
    map_path = write(tmp_path, "contoso.json.gz", gzip.compress(json.dumps(CONFLICTING_MAP).encode(), mtime=0))
    result = call(registry_or, "resolve_imports", path=app, dll_path=dll_path, map_path=map_path, folded="first")
    assert result["ok"] is True, result["error"]
    rows = by_placeholder(result)
    assert rows["Ordinal_synth_1"]["new_name"] == "Alpha" and rows["Ordinal_synth_1"]["origin"] == "synth.dll"
    forwarded = rows["Ordinal_synth_5"]
    assert forwarded["new_name"] == "socket_from_map"  # synth!#5 -> ws2_32!#23, named by the map
    assert "forwarded to ws2_32!#23" in forwarded["origin"]
    assert rows["Ordinal_synth_2"]["reason"] == "ordinal_missing_from_the_map"
    assert rows["Ordinal_contoso_7"]["new_name"] == "ContosoInit"
    folded = rows["Ordinal_contoso_8"]
    assert folded["new_name"] == "FoldX" and "FoldY" in folded["note"]
    assert rows["Ordinal_WS2_32_23"]["new_name"] == "socket_from_map"
    assert rows["Ordinal_WS2_32_115"]["reason"] == "ordinal_missing_from_the_map"  # nothing else names ws2_32
    sources = {row["kind"]: row for row in result["data"]["sources"]}
    assert set(sources) == {"dll", "map"}
    assert sources["dll"]["modules"] == ["synth"] and sources["dll"]["arch"] == "x64"
    assert sources["map"]["modules"] == ["contoso", "synth", "ws2_32"]
    assert sources["map"]["relevant_entries"] == 3 and sources["map"]["new_entries"] == 2  # the DLL keeps synth!#1
    assert result["data"]["conflicts"] == [{"module": "synth", "ordinal": 1, "kept": "Alpha", "kept_origin": "synth.dll",
                                            "other": "MapAlpha", "other_origin": "contoso.json.gz"}]
    assert any("forwarded by ordinal" in warning for warning in result["warnings"])


def test_resolve_imports_folded_report_lists_candidates(registry_or, app, tmp_path):
    map_path = write(tmp_path, "contoso.json", json.dumps(MAP_DOCUMENT).encode())
    rows = by_placeholder(call(registry_or, "resolve_imports", path=app, map_path=map_path))
    assert rows["Ordinal_contoso_8"]["reason"] == "identical_code_folding"
    assert "FoldX, FoldY" in rows["Ordinal_contoso_8"]["detail"]
    assert rows["Ordinal_WS2_32_115"]["reason"] == "ordinal_missing_from_the_map"  # the map names only #23


@pytest.mark.parametrize("name, data", [("contoso.lib", build_import_library()), ("contoso.def", DEF_TEXT)])
def test_resolve_imports_with_an_import_library_or_def_file(registry_or, app, tmp_path, name, data):
    map_path = write(tmp_path, name, data)
    result = call(registry_or, "resolve_imports", path=app, map_path=map_path)
    rows = by_placeholder(result)
    assert rows["Ordinal_contoso_7"]["new_name"] == "ContosoInit" and rows["Ordinal_contoso_7"]["origin"] == name


def test_resolve_imports_dll_module_alias(registry_or, tmp_path, dll):
    dll_path, _rvas = dll
    app = write(tmp_path, "copy.exe", build_importer([("wsock_copy.dll", [1])]))
    result = call(registry_or, "resolve_imports", path=app, dll_path=dll_path, dll_module="WSOCK_COPY.dll")
    assert by_placeholder(result)["Ordinal_wsock_copy_1"]["new_name"] == "Alpha"
    assert result["data"]["sources"][0]["modules"] == ["synth", "wsock_copy"]
    map_path = write(tmp_path, "single.def", b"LIBRARY contoso\nEXPORTS\n  ContosoInit @1\n")
    result = call(registry_or, "resolve_imports", path=app, map_path=map_path, dll_module="wsock_copy")
    assert by_placeholder(result)["Ordinal_wsock_copy_1"]["new_name"] == "ContosoInit"
    bad = call(registry_or, "resolve_imports", path=app, dll_module="\x01")
    assert bad["error"]["code"] == "invalid_input" and "dll_module" in bad["error"]["message"]


def test_resolve_imports_warns_about_sources_that_do_not_apply(registry_or, tmp_path, dll):
    dll_path, _rvas = dll
    app = write(tmp_path, "ws.exe", build_importer([("WS2_32.dll", [23])]))
    other_arch = dict(MAP_DOCUMENT, tables=[{"module": "ws2_32", "arch": "arm64", "ordinals": {"23": "arm_socket"}}])
    arm_map = write(tmp_path, "arm.json", json.dumps(other_arch).encode())
    result = call(registry_or, "resolve_imports", path=app, dll_path=dll_path, map_path=arm_map)
    assert any("provides synth" in warning for warning in result["warnings"])
    assert any("has tables for arm64 only" in warning for warning in result["warnings"])
    unrelated = write(tmp_path, "contoso.def", DEF_TEXT)
    result = call(registry_or, "resolve_imports", path=app, map_path=unrelated)
    assert any("names contoso" in warning for warning in result["warnings"])
    row = by_placeholder(result)["Ordinal_WS2_32_23"]
    assert row["status"] == "unresolved" and row["reason"] == "no_map_for_the_module"  # nothing else is consulted


def test_resolve_imports_skips_a_dll_of_another_architecture(registry_or, app, tmp_path):
    data, _rvas = build_dll(machine=0x014C, pe32_plus=False)
    x86_dll = write(tmp_path, "synth.dll", data)
    result = call(registry_or, "resolve_imports", path=app, dll_path=x86_dll)
    assert result["data"]["sources"][0]["skipped"] == "synth.dll is x86 but the binary is x64"
    assert by_placeholder(result)["Ordinal_synth_1"]["status"] == "unresolved"
    forced = call(registry_or, "resolve_imports", path=app, dll_path=x86_dll, allow_arch_mismatch=True)
    assert by_placeholder(forced)["Ordinal_synth_1"]["new_name"] == "Alpha"
    assert any("used anyway" in warning for warning in forced["warnings"])


def test_resolve_imports_of_a_pe32_image(registry_or, tmp_path, winsock_map):
    data = build_importer([("WS2_32.dll", [23, 115, "bind"])], pe32_plus=False, machine=0x014C, image_base=0x400000)
    result = call(registry_or, "resolve_imports", path=write(tmp_path, "x86.exe", data), map_path=winsock_map)
    assert result["data"]["image"] == {"machine": "0x014c", "arch": "x86", "pe32_plus": False,
                                       "image_base": "0x400000"}
    rows = by_placeholder(result)
    assert rows["Ordinal_WS2_32_23"]["new_name"] == "SynthSocket32"  # the x86 table wins for an x86 image
    assert rows["Ordinal_WS2_32_115"]["new_name"] == "SynthStartup"  # the "any" table fills the rest


def test_resolve_imports_without_imports_by_ordinal(registry_or, tmp_path, tiny_pe):
    result = call(registry_or, "resolve_imports", path=write(tmp_path, "byname.exe",
                                                            build_importer([("KERNEL32.dll", ["ExitProcess"])])))
    assert result["ok"] is True and result["data"]["imports"]["total"] == 0
    assert any("imports nothing by ordinal" in warning for warning in result["warnings"])
    empty = call(registry_or, "resolve_imports", path=tiny_pe)  # a PE without an import directory
    assert empty["ok"] is True and empty["data"]["counts"]["thunks"] == 0


def test_resolve_imports_truncated_input(registry_or, app, tmp_path):
    data = open(app, "rb").read()
    damaged_tables = write(tmp_path, "cut.exe", data[:SECTION_FILE + 0x20])
    result = call(registry_or, "resolve_imports", path=damaged_tables)
    assert result["ok"] is True and any("cut.exe is truncated" in w for w in result["warnings"])
    headers_only = write(tmp_path, "headers.exe", data[:0x60])
    result = call(registry_or, "resolve_imports", path=headers_only)
    assert result["error"]["code"] == "analysis_failed" and "cannot be parsed" in result["error"]["message"]


@pytest.mark.parametrize("name, data", [
    ("empty.exe", b""),
    ("garbage.bin", bytes(range(256)) * 4),
    ("x.elf", b"\x7fELF" + bytes(60)),
    ("dos.exe", b"MZ" + bytes(62)),
])
def test_resolve_imports_refuses_other_formats(registry_or, tmp_path, name, data):
    result = call(registry_or, "resolve_imports", path=write(tmp_path, name, data))
    assert result["ok"] is False and result["error"]["code"] == "unsupported_binary"


def test_resolve_imports_rejects_bad_sources(registry_or, app, dll, tmp_path):
    dll_path, _rvas = dll
    result = call(registry_or, "resolve_imports", path=app, map_path=dll_path)
    assert result["error"]["code"] == "invalid_input" and "pass a DLL as dll_path" in result["error"]["message"]
    not_pe = write(tmp_path, "notes.txt", b"hello")
    result = call(registry_or, "resolve_imports", path=app, dll_path=not_pe)
    assert result["error"]["code"] == "unsupported_binary"
    broken = write(tmp_path, "broken.dll", open(dll_path, "rb").read()[:0x60])
    result = call(registry_or, "resolve_imports", path=app, dll_path=broken)
    assert result["error"]["code"] == "analysis_failed" and "export directory" in result["error"]["message"]
    no_exports = write(tmp_path, "noexp.dll", build_importer([("KERNEL32.dll", ["ExitProcess"])]))
    result = call(registry_or, "resolve_imports", path=app, dll_path=no_exports)
    assert result["ok"] is True and any("no export directory" in w for w in result["warnings"])
    result = call(registry_or, "resolve_imports", path=app, dll_path=str(tmp_path / "missing.dll"))
    assert result["error"]["code"] == "file_not_found"


def test_unreadable_map_source_is_an_analysis_error(registry_or, app, tmp_path):
    """A damaged map file fails the call: no bundled fallback could quietly stand in for it."""
    damaged = write(tmp_path, "damaged.json.gz", b"\x1f\x8b\x08\x00broken")
    for tool, arguments in (("resolve_imports", {"path": app, "map_path": damaged}),
                            ("resolve_symbols", {"analysis": {"imports": []}, "map_path": damaged}),
                            ("resolve_ordinals", {"path": damaged})):
        result = call(registry_or, tool, **arguments)
        assert result["error"]["code"] == "analysis_failed", (tool, result["error"])
        assert "cannot be read as an ordinal map source" in result["error"]["message"]


def test_long_lists_are_capped(registry_or, app, dll, tmp_path, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_CONFLICTS", 0)
    monkeypatch.setattr(adapter, "MAX_MODULE_ROWS", 1)
    dll_path, _rvas = dll
    map_path = write(tmp_path, "contoso.json", json.dumps(CONFLICTING_MAP).encode())
    result = call(registry_or, "resolve_imports", path=app, dll_path=dll_path, map_path=map_path)
    assert result["data"]["conflicts"] == [] and len(result["data"]["modules"]) == 1
    assert result["meta"]["truncated"] is True
    assert any("source conflicts" in w for w in result["warnings"]) and any("modules" in w for w in result["warnings"])


def test_placeholder_already_named_by_the_map_keeps_its_row(registry_or, tmp_path):
    app = write(tmp_path, "self.exe", build_importer([("selfnamed.dll", [4])]))
    document = dict(MAP_DOCUMENT, tables=[{"module": "selfnamed", "arch": "any", "ordinals": {"4": "Ordinal_selfnamed_4"}}])
    map_path = write(tmp_path, "self.json", json.dumps(document).encode())
    row = by_placeholder(call(registry_or, "resolve_imports", path=app, map_path=map_path))["Ordinal_selfnamed_4"]
    assert row["status"] == "resolved" and row["new_name"] == "Ordinal_selfnamed_4" and row["module"] == "selfnamed"


def test_dll_with_ordinals_past_0xffff_is_not_an_internal_error(registry_or, app, tmp_path):
    # An ordinal base of 0x10000 numbers every export (the '#n' forwarder included) past the 16-bit range.
    data, _rvas = build_dll(base=0x10000)
    result = call(registry_or, "resolve_imports", path=app, dll_path=write(tmp_path, "synth.dll", data))
    assert result["ok"] is True, result["error"]
    assert by_placeholder(result)["Ordinal_synth_5"]["status"] == "unresolved"
    assert not any("forwarded by ordinal" in warning for warning in result["warnings"])


def test_image_base_near_2_64_wraps_instead_of_failing(registry_or, tmp_path, winsock_map):
    data = build_importer([("WS2_32.dll", [23])], image_base=0xFFFFFFFFFFFFF000)
    result = call(registry_or, "resolve_imports", path=write(tmp_path, "wrap.exe", data), map_path=winsock_map)
    assert result["ok"] is True, result["error"]
    row = by_placeholder(result)["Ordinal_WS2_32_23"]
    assert row["new_name"] == "SynthSocket64"
    assert int(row["address"], 16) == (0xFFFFFFFFFFFFF000 + int(row["iat_rva"], 16)) % 2**64
    assert any("wrap around" in warning for warning in result["warnings"])


# ---------------------------------------------------------------------------------------------- resolve_symbols


SYMBOLS = {
    "arch": "windows-x86_64",
    "imports": [
        {"name": "Ordinal_WS2_32_23", "address": "0x140003000", "module": "WS2_32.dll", "kind": "ImportAddressSymbol"},
        {"name": "__imp_Ordinal_WS2_32_115", "address": 5368721416, "module": "WS2_32.dll"},
        {"name": "#2", "address": "0x140003010", "module": "OLEAUT32.dll"},
        {"name": "Ordinal_WS2_32_19", "address": "0x140003018", "module": "WS2_32.dll", "ordinal": 20},
        {"name": "closesocket_wrong", "address": "0x140003020", "module": "WS2_32.dll", "ordinal": 3,
         "by_ordinal": True, "kind": "ImportAddressSymbol"},
        {"name": "ExitProcess", "address": "0x140003028", "module": "KERNEL32.dll"},
        {"name": "Ordinal_contoso_7", "address": "0x140003030"},
    ],
}


def symbol_rows(result):
    return {row["name"]: row for row in result["data"]["results"]["items"]}


def test_resolve_symbols(registry_or, winsock_map):
    result = call(registry_or, "resolve_symbols", analysis=SYMBOLS, map_path=winsock_map)
    assert result["ok"] is True, result["error"]
    assert result["meta"]["analysis_source"] == "caller_supplied"
    data = result["data"]
    assert data["arch"] == "x64"
    assert data["counts"] == {"symbols": 7, "placeholders": 5, "ignored": 2, "by_ordinal": 1}
    rows = symbol_rows(result)
    socket = rows["Ordinal_WS2_32_23"]
    assert socket["new_name"] == "SynthSocket64" and socket["kind"] == "ImportAddressSymbol"
    assert socket["origin"] == "winsock.json"
    assert rows["__imp_Ordinal_WS2_32_115"]["new_name"] == "__imp_SynthStartup"
    assert rows["__imp_Ordinal_WS2_32_115"]["target"] == "SynthStartup"
    assert rows["#2"]["new_name"] == "SynthAllocString" and rows["#2"]["address"] == "0x140003010"
    assert rows["Ordinal_WS2_32_19"]["reason"] == "name_and_recorded_ordinal_disagree"
    mismatch = rows["closesocket_wrong"]
    assert mismatch["status"] == "mismatch" and mismatch["expected"] == "SynthClose"
    assert mismatch["reason"] == "name_disagrees_with_map" and mismatch["origin"] == "winsock.json"
    assert mismatch["detail"] == "winsock.json names ws2_32!#3 SynthClose"
    assert rows["Ordinal_contoso_7"]["reason"] == "no_map_for_the_module"
    assert "ExitProcess" not in rows
    assert data["summary"]["mismatches"] == 1 and data["summary"]["resolved"] == 3
    assert [row["kind"] for row in data["sources"]] == ["map"]


def test_resolve_symbols_without_a_map_file_checks_no_names(registry_or, dll):
    """Without map_path there is no reference for names Binary Ninja assigned itself (a DLL is not one, as in
    the plugin), so no mismatch is reported; without any source no placeholder is named."""
    result = call(registry_or, "resolve_symbols", analysis=SYMBOLS)
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["counts"] == {"symbols": 7, "placeholders": 5, "ignored": 2, "by_ordinal": 1}
    rows = symbol_rows(result)
    assert "closesocket_wrong" not in rows
    assert rows["Ordinal_WS2_32_23"]["status"] == "unresolved" and rows["Ordinal_WS2_32_23"]["fixable"] is True
    assert data["summary"]["resolved"] == 0 and data["summary"]["mismatches"] == 0 and data["sources"] == []
    assert any("bundles none" in warning for warning in result["warnings"])
    dll_path, _rvas = dll
    with_dll = call(registry_or, "resolve_symbols", analysis=SYMBOLS, dll_path=dll_path)
    assert with_dll["ok"] is True and with_dll["data"]["summary"]["mismatches"] == 0


def test_resolve_symbols_renames_mismatches_on_request(registry_or, winsock_map):
    planner = plugins.import_core(PLUGIN, adapter.PACKAGE, "planner")
    result = call(registry_or, "resolve_symbols", analysis=SYMBOLS, map_path=winsock_map, rename_mismatched=True)
    row = symbol_rows(result)["closesocket_wrong"]
    assert row["status"] == "resolved" and row["new_name"] == "SynthClose" and row["expected"] == "SynthClose"
    assert row["note"] == planner.NOTE_MISMATCH and "bundled" not in row["note"]
    assert row["origin"] == "winsock.json"


def test_resolve_symbols_with_a_map_and_folded_first(registry_or, tmp_path):
    map_path = write(tmp_path, "contoso.json", json.dumps(MAP_DOCUMENT).encode())
    analysis = {"imports": [{"name": "Ordinal_contoso_8", "address": 4096},
                            {"name": "Ordinal_contoso_7", "address": 4104}]}
    result = call(registry_or, "resolve_symbols", analysis=analysis, map_path=map_path, folded="first")
    rows = symbol_rows(result)
    assert rows["Ordinal_contoso_8"]["new_name"] == "FoldX" and rows["Ordinal_contoso_7"]["new_name"] == "ContosoInit"
    assert result["data"]["arch"] is None


def test_resolve_symbols_honest_answers_for_thin_data(registry_or):
    empty = call(registry_or, "resolve_symbols", analysis={"imports": []})
    assert empty["ok"] is True and empty["data"]["results"]["total"] == 0
    assert any("no import symbols" in w for w in empty["warnings"])
    names = call(registry_or, "resolve_symbols", analysis={"imports": [{"name": "CreateFileW", "address": 1}],
                                                           "arch": "sparc"})
    assert names["data"]["counts"]["ignored"] == 1
    assert any("is an ordinal placeholder" in w for w in names["warnings"])
    assert any("'sparc'" in w for w in names["warnings"])
    repeated = {"imports": [{"name": "#23", "address": 1, "module": "ws2_32"}] * 2}
    result = call(registry_or, "resolve_symbols", analysis=repeated)
    assert result["data"]["counts"]["symbols"] == 1 and any("repeats" in w for w in result["warnings"])


def test_resolve_symbols_keeps_a_placeholder_the_map_names_after_itself(registry_or, tmp_path):
    document = dict(MAP_DOCUMENT, tables=[{"module": "selfnamed", "arch": "any", "ordinals": {"4": "Ordinal_selfnamed_4"}}])
    map_path = write(tmp_path, "self.json", json.dumps(document).encode())
    result = call(registry_or, "resolve_symbols", analysis={"imports": [{"name": "Ordinal_selfnamed_4", "address": 8}]},
                  map_path=map_path)
    assert result["data"]["counts"]["placeholders"] == 1 and result["data"]["results"]["total"] == 1
    row = symbol_rows(result)["Ordinal_selfnamed_4"]
    assert row["status"] == "resolved" and row["new_name"] == "Ordinal_selfnamed_4" and row["module"] == "selfnamed"
    assert row["ordinal"] == 4 and row["note"] == "already carries the map's name"


def test_resolve_symbols_rejects_malformed_analysis(registry_or):
    result = call(registry_or, "resolve_symbols", analysis={"imports": [{"name": "#1"}]})
    assert result["error"]["code"] == "invalid_input" and "$.analysis.imports[0]" in result["error"]["message"]
    result = call(registry_or, "resolve_symbols", analysis={"imports": [], "functions": []})
    assert result["error"]["code"] == "invalid_input"
    result = call(registry_or, "resolve_symbols", analysis={"imports": [{"name": "#1", "address": "0xZZ"}]})
    assert result["error"]["code"] == "invalid_input"


# ---------------------------------------------------------------------------------------------- list_exports


def test_list_exports(registry_or, dll):
    dll_path, rvas = dll
    result = call(registry_or, "list_exports", path=dll_path)
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["module"] == "synth" and data["dll_name"] == "synth.dll" and data["present"] is True
    assert data["arch"] == "x64" and data["machine"] == "0x8664" and data["ordinal_base"] == 1
    assert data["timestamp"] == 0x5F000000
    assert data["counts"] == {"entries": 7, "functions": 7, "names": 3, "named_ordinals": 2, "ordinal_only": 4,
                              "forwarders": 3, "forwarder_named": 1, "forwarded_by_ordinal": 1, "map_entries": 3,
                              "pdb_named": 0, "pdb_folded": 0, "unnamed": 2}
    assert data["codeview"] == {"pdb_name": "synth.pdb", "guid": str(GUID), "age": 1,
                                "signature": GUID.hex.upper() + "1"}
    assert data["pdb"] is None
    rows = data["exports"]["items"]
    assert [(row["ordinal"], row["name"]) for row in rows] == [
        (1, "Alpha"), (1, "AlphaAlias"), (2, None), (3, "Gamma"), (4, None), (5, None), (7, None)]
    assert rows[0]["rva"] == hex(rvas["alpha"]) and rows[0]["name_source"] == "export"
    assert rows[3]["forwarder"] == "NTDLL.RtlGamma" and rows[3]["rva"] is None
    assert rows[4]["forwarder_target"] == {"module": "USER32", "name": "AppendMenuW", "ordinal": None}
    assert rows[4]["map_name"] == "AppendMenuW" and rows[4]["name_source"] == "forwarder"
    assert rows[5]["forwarder_target"] == {"module": "WS2_32", "name": None, "ordinal": 23}
    assert rows[5]["map_name"] is None and rows[2]["name_source"] is None
    assert any("pdb_path" in warning for warning in result["warnings"])


def test_list_exports_with_a_matching_pdb(registry_or, dll, tmp_path):
    dll_path, rvas = dll
    pdb_path = write(tmp_path, "synth.pdb", build_pdb(rvas))
    result = call(registry_or, "list_exports", path=dll_path, pdb_path=pdb_path, module="renamed.dll", limit=3,
                  offset=4)
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["module"] == "renamed"
    assert data["pdb"] == {"name": "synth.pdb", "guid": str(GUID), "age": 1, "publics": 4, "matches": True}
    assert data["counts"]["pdb_named"] == 1 and data["counts"]["pdb_folded"] == 1 and data["counts"]["unnamed"] == 0
    rows = {row["ordinal"]: row for row in data["exports"]["items"]}
    assert rows[7]["candidates"] == ["FoldA", "FoldB"] and rows[7]["name_source"] == "pdb"
    full = call(registry_or, "list_exports", path=dll_path, pdb_path=pdb_path)
    hidden = [row for row in full["data"]["exports"]["items"] if row["ordinal"] == 2][0]
    assert hidden["map_name"] == "Hidden" and hidden["name_source"] == "pdb"
    page = result["data"]["exports"]
    assert page["total"] == 7 and page["returned"] == 3 and page["next_offset"] is None
    assert result["meta"]["truncated"] is True


def test_list_exports_rejects_an_unusable_module(registry_or, dll):
    dll_path, _rvas = dll
    result = call(registry_or, "list_exports", path=dll_path, module="...")
    assert result["error"]["code"] == "invalid_input" and "module" in result["error"]["message"]


def test_list_exports_pdb_errors(registry_or, dll, tmp_path):
    dll_path, rvas = dll
    other = write(tmp_path, "other.pdb", build_pdb(rvas, guid=uuid.UUID(int=1)))
    result = call(registry_or, "list_exports", path=dll_path, pdb_path=other)
    assert result["error"]["code"] == "invalid_input" and "does not belong to synth.dll" in result["error"]["message"]
    no_cv, _ = build_dll(codeview=False)
    plain = write(tmp_path, "plain.dll", no_cv)
    result = call(registry_or, "list_exports", path=plain, pdb_path=write(tmp_path, "synth.pdb", build_pdb(rvas)))
    assert result["error"]["code"] == "invalid_input" and "no CodeView record" in result["error"]["message"]
    result = call(registry_or, "list_exports", path=dll_path, pdb_path=write(tmp_path, "x.pdb", b"not a pdb"))
    assert result["error"]["code"] == "unsupported_binary"
    truncated = write(tmp_path, "cut.pdb", build_pdb(rvas)[:600])
    result = call(registry_or, "list_exports", path=dll_path, pdb_path=truncated)
    assert result["error"]["code"] == "analysis_failed"


def test_list_exports_pdb_parse_honours_the_deadline(registry_or, dll, tmp_path, monkeypatch):
    dll_path, rvas = dll
    pdb_path = write(tmp_path, "synth.pdb", build_pdb(rvas))
    pdb = plugins.import_core(PLUGIN, adapter.PACKAGE, "pdb")
    errors = plugins.import_core(PLUGIN, adapter.PACKAGE, "errors")

    def endless(data, *, should_stop=None):
        while not should_stop():  # the adapter passes ctx.should_stop as the core's stop callback
            time.sleep(0.01)
        raise errors.ParseError("cancelled")

    monkeypatch.setattr(pdb, "read_pdb", endless)
    result = registry_or.dispatch("ordinal-resolver.list_exports", {"path": dll_path, "pdb_path": pdb_path},
                                  deadline=time.monotonic() + 0.3)
    assert result["ok"] is False and result["error"]["code"] == "timeout", result["error"]


def test_list_exports_checks_the_codeview_record_before_parsing_the_pdb(registry_or, dll, tmp_path, monkeypatch):
    _dll_path, rvas = dll
    pdb = plugins.import_core(PLUGIN, adapter.PACKAGE, "pdb")

    def never(data, **kwargs):
        raise AssertionError("a program database that cannot match must not be parsed")

    monkeypatch.setattr(pdb, "read_pdb", never)
    no_cv, _ = build_dll(codeview=False)
    plain = write(tmp_path, "plain.dll", no_cv)
    result = call(registry_or, "list_exports", path=plain, pdb_path=write(tmp_path, "synth.pdb", build_pdb(rvas)))
    assert result["error"]["code"] == "invalid_input" and "no CodeView record" in result["error"]["message"]


def test_list_exports_of_an_image_without_exports(registry_or, app):
    result = call(registry_or, "list_exports", path=app)
    assert result["ok"] is True and result["data"]["present"] is False and result["data"]["exports"]["total"] == 0
    assert result["data"]["codeview"] is None
    assert "app.exe has no export directory" in result["warnings"]


def test_list_exports_damaged_and_wrong_format(registry_or, dll, tmp_path):
    dll_path, _rvas = dll
    data = open(dll_path, "rb").read()
    result = call(registry_or, "list_exports", path=write(tmp_path, "cut.dll", data[:0x60]))
    assert result["error"]["code"] == "analysis_failed"
    result = call(registry_or, "list_exports", path=write(tmp_path, "cut2.dll", data[:SECTION_FILE + 0x40]))
    assert result["ok"] is True and result["data"]["counts"]["entries"] == 0  # the export directory was cut off
    assert any("cut2.dll is truncated" in w for w in result["warnings"])
    for name, content in (("e.dll", b""), ("g.dll", os.urandom(0) + b"\x00\xff" * 64)):
        result = call(registry_or, "list_exports", path=write(tmp_path, name, content))
        assert result["error"]["code"] == "unsupported_binary"


# ---------------------------------------------------------------------------------------------- parse_map


def test_parse_map_documents(registry_or, tmp_path):
    for name, content in (("m.json", json.dumps(MAP_DOCUMENT).encode()),
                          ("m.json.gz", gzip.compress(json.dumps(MAP_DOCUMENT).encode(), mtime=0)),
                          ("bom.json", b"\xef\xbb\xbf\n" + json.dumps(MAP_DOCUMENT).encode())):
        result = call(registry_or, "parse_map", path=write(tmp_path, name, content))
        assert result["ok"] is True, (name, result["error"])
        data = result["data"]
        assert data["kind"] == "map" and data["source"] == "synthetic test map"
        assert data["modules"] == ["contoso", "ws2_32"] and data["entry_count"] == 2 and data["candidate_count"] == 1
        assert data["tables"][0] == {"module": "contoso", "arch": "any", "entries": 1, "candidates": 1, "source": None}
        assert data["entries"]["items"] == [
            {"module": "contoso", "arch": "any", "ordinal": 7, "name": "ContosoInit", "candidates": None},
            {"module": "contoso", "arch": "any", "ordinal": 8, "name": None, "candidates": ["FoldX", "FoldY"]},
            {"module": "ws2_32", "arch": "x64", "ordinal": 23, "name": "socket_from_map", "candidates": None},
        ]
    one = call(registry_or, "parse_map", path=write(tmp_path, "m2.json", json.dumps(MAP_DOCUMENT).encode()),
               module="WS2_32.dll", limit=1)
    assert one["data"]["entries"]["total"] == 1 and one["data"]["entries"]["items"][0]["ordinal"] == 23
    none = call(registry_or, "parse_map", path=write(tmp_path, "m3.json", json.dumps(MAP_DOCUMENT).encode()),
                module="absent")
    assert none["data"]["entries"]["total"] == 0 and any("no table for absent" in w for w in none["warnings"])


def test_parse_map_refuses_bracket_bombs_unparsed(registry_or, tmp_path, monkeypatch):
    """A few kilobytes of gzip can hold 64 MiB of empty brackets: they would parse into gigabytes."""
    core = plugins.import_core("ordinal-resolver", "ordinal_resolver", "ordinal_map")

    def no_parsing(data):
        raise AssertionError("the core must not parse a refused document")

    monkeypatch.setattr(core, "decode_document", no_parsing)
    bomb = b'{"format": "ordinal-resolver-map", "tables": [' + b"[]," * 2_100_000 + b"[]]}"
    for name, content in (("bomb.json.gz", gzip.compress(bomb, mtime=0)), ("bomb.json", bomb)):
        result = call(registry_or, "parse_map", path=write(tmp_path, name, content))
        assert result["error"]["code"] == "limit_exceeded", (name, result["error"])
        assert "more than a valid document can" in result["error"]["message"]
    monkeypatch.undo()
    nested = gzip.compress(gzip.compress(json.dumps(MAP_DOCUMENT).encode(), mtime=0), mtime=0)
    result = call(registry_or, "parse_map", path=write(tmp_path, "twice.json.gz", nested))
    assert result["error"]["code"] == "analysis_failed" and "not valid UTF-8" in result["error"]["message"]
    damaged = call(registry_or, "parse_map", path=write(tmp_path, "damaged.json.gz", b"\x1f\x8b\x08\x00broken"))
    assert damaged["error"]["code"] == "analysis_failed"


def test_parse_map_pages_across_tables(registry_or, tmp_path):
    path = write(tmp_path, "m.json", json.dumps(MAP_DOCUMENT).encode())
    pages = [call(registry_or, "parse_map", path=path, offset=offset, limit=1) for offset in range(4)]
    assert [(p["data"]["entries"]["items"] or [{}])[0].get("ordinal") for p in pages] == [7, 8, 23, None]
    assert [p["data"]["entries"]["next_offset"] for p in pages] == [1, 2, None, None]
    assert all(p["data"]["entries"]["total"] == 3 and p["meta"]["truncated"] for p in pages)
    whole = call(registry_or, "parse_map", path=path)
    assert whole["data"]["entries"]["returned"] == 3 and whole["meta"]["truncated"] is False


def test_parse_map_large_table_is_paged_in_linear_time(registry_or, tmp_path):
    ordinals = {str(i): f"Func{i}" for i in range(1, 0x10000)}
    document = dict(MAP_DOCUMENT, tables=[{"module": "big", "arch": "any", "ordinals": ordinals}])
    path = write(tmp_path, "big.json", json.dumps(document).encode())
    result = call(registry_or, "parse_map", path=path, offset=0xFFF0, limit=100)
    page = result["data"]["entries"]
    assert page["total"] == 0xFFFF and page["returned"] == 0xF and page["next_offset"] is None
    assert page["items"][-1] == {"module": "big", "arch": "any", "ordinal": 0xFFFF, "name": "Func65535",
                                 "candidates": None}


def test_parse_map_import_library_and_def(registry_or, tmp_path):
    lib = call(registry_or, "parse_map", path=write(tmp_path, "contoso.lib", build_import_library()))
    assert lib["ok"] is True, lib["error"]
    assert lib["data"]["kind"] == "import_library"
    assert [(t["module"], t["arch"], t["entries"]) for t in lib["data"]["tables"]] == [
        ("contoso", "x86", 1), ("contoso", "x64", 1)]
    assert {item["name"] for item in lib["data"]["entries"]["items"]} == {"ContosoInit"}
    definition = call(registry_or, "parse_map", path=write(tmp_path, "contoso.def", DEF_TEXT))
    assert definition["data"]["kind"] == "module_definition"
    assert [(e["ordinal"], e["name"]) for e in definition["data"]["entries"]["items"]] == [
        (7, "ContosoInit"), (9, "ContosoHidden")]
    nolib = call(registry_or, "parse_map", path=write(tmp_path, "nolib.def", b"EXPORTS\n  Foo @3\n"))
    assert nolib["data"]["modules"] == ["nolib"]
    named = call(registry_or, "parse_map", path=write(tmp_path, "nolib2.def", b"EXPORTS\n  Foo @3\n"), module="bar")
    assert named["data"]["modules"] == ["bar"]
    empty_lib = call(registry_or, "parse_map", path=write(tmp_path, "empty.lib", b"!<arch>\n"))
    assert empty_lib["data"]["tables"] == [] and any("no ordinal tables" in w for w in empty_lib["warnings"])


@pytest.mark.parametrize("name, content, code", [
    ("bad.json.gz", b"\x1f\x8b\x08\x00garbage", "analysis_failed"),
    ("bad.json", b'{"format": "ordinal-resolver-map", "version": 1, "tables": [', "analysis_failed"),
    ("wrong.json", b'{"format": "something-else"}', "analysis_failed"),
    ("bad.def", b"this is not a def file\n", "analysis_failed"),
    ("cut.lib", b"!<arch>\n" + b"x" * 30, "analysis_failed"),
    ("empty.json", b"", "unsupported_binary"),
    ("noise.bin", bytes(range(1, 255)), "unsupported_binary"),
    ("image.exe", None, "unsupported_binary"),
])
def test_parse_map_errors(registry_or, tmp_path, tiny_pe, name, content, code):
    path = tiny_pe if content is None else write(tmp_path, name, content)
    result = call(registry_or, "parse_map", path=path)
    assert result["ok"] is False and result["error"]["code"] == code, result["error"]


def test_parse_map_limits(registry_or, tmp_path, monkeypatch):
    ordinal_map = plugins.import_core(PLUGIN, adapter.PACKAGE, "ordinal_map")
    map_sources = plugins.import_core(PLUGIN, adapter.PACKAGE, "map_sources")
    monkeypatch.setattr(ordinal_map, "MAX_FILE_BYTES", 16)
    monkeypatch.setattr(map_sources, "MAX_LIBRARY_BYTES", 16)
    result = call(registry_or, "parse_map", path=write(tmp_path, "m.json", json.dumps(MAP_DOCUMENT).encode()))
    assert result["error"]["code"] == "limit_exceeded"
    result = call(registry_or, "parse_map", path=write(tmp_path, "c.lib", build_import_library()))
    assert result["error"]["code"] == "limit_exceeded"
    result = call(registry_or, "parse_map", path=write(tmp_path, "x.json", b"{}"), module="\x01")
    assert result["error"]["code"] == "invalid_input"


def build_wide_import_library(count: int) -> bytes:
    """An import library importing ordinal 1 from ``count`` different DLLs (d0.dll, d1.dll, ...), x64."""
    return b"!<arch>\n" + b"".join(
        _member(f"d{i}.dll/".encode(), _short_import(0x8664, f"F{i}", f"d{i}.dll", 1, 0)) for i in range(count))


def test_import_library_with_more_tables_than_the_cap_is_listed_truncated(registry_or, tmp_path):
    # The core caps map documents at MAX_TABLES tables, but not import libraries: one table per DLL.
    count = adapter.MAX_TABLES + 76
    lib = write(tmp_path, "wide.lib", build_wide_import_library(count))
    for arguments in ({"limit": 1}, {"module": "d5"}):
        result = call(registry_or, "parse_map", path=lib, **arguments)
        assert result["ok"] is True, (arguments, result["error"])
        data = result["data"]
        assert len(data["modules"]) == adapter.MAX_TABLES and len(data["tables"]) == adapter.MAX_TABLES
        assert data["entry_count"] == count and result["meta"]["truncated"] is True
        assert any(f"covers {count} modules" in w for w in result["warnings"])
        assert any(f"holds {count} tables" in w for w in result["warnings"])
    one = call(registry_or, "parse_map", path=lib, module="d5")
    assert one["data"]["entries"]["items"] == [
        {"module": "d5", "arch": "x64", "ordinal": 1, "name": "F5", "candidates": None}]
    looked_up = call(registry_or, "resolve_ordinals", path=lib, module="d5", arch="x64")
    assert looked_up["ok"] is True, looked_up["error"]
    assert len(looked_up["data"]["modules"]) == adapter.MAX_TABLES
    assert looked_up["data"]["results"]["items"][0]["name"] == "F5"
    assert looked_up["meta"]["truncated"] is True  # the module list was cut, not silently
    assert any(f"covers {count} modules" in w for w in looked_up["warnings"])
    symbols = call(registry_or, "resolve_symbols", analysis={"imports": []}, map_path=lib)
    assert symbols["ok"] is True, symbols["error"]
    assert len(symbols["data"]["sources"][0]["modules"]) == adapter.MAX_CANDIDATES
    assert symbols["meta"]["truncated"] is True
    assert any(f"covers {count} modules" in w and "source row" in w for w in symbols["warnings"])


# ---------------------------------------------------------------------------------------------- resolve_ordinals


def test_resolve_ordinals(registry_or, winsock_map):
    result = call(registry_or, "resolve_ordinals", path=winsock_map, module="WS2_32.dll", ordinals=[23, 115, 65535],
                  arch="amd64")
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["kind"] == "map" and data["source"] == "synthetic winsock test map"
    assert data["module"] == "ws2_32" and data["arch"] == "x64" and data["has_map"] is True
    assert data["arches"] == ["any", "x86", "x64"] and data["modules"] == ["oleaut32", "ws2_32"]
    assert data["entry_count"] == 3 and data["candidate_count"] == 1
    assert [(row["ordinal"], row["name"]) for row in data["results"]["items"]] == [
        (23, "SynthSocket64"), (115, "SynthStartup"), (65535, None)]  # the x64 table wins over "any"
    assert data["results"]["items"][0]["origin"] == "winsock.json"
    assert any("65535" in w and "winsock.json" in w for w in result["warnings"])
    assert result["meta"]["inputs"][0]["name"] == "winsock.json"
    neutral = call(registry_or, "resolve_ordinals", path=winsock_map, module="ws2_32", ordinals=[23])
    assert neutral["data"]["arch"] is None and neutral["data"]["results"]["items"][0]["name"] == "SynthSocket"


def test_resolve_ordinals_lists_a_table_with_candidates(registry_or, winsock_map):
    result = call(registry_or, "resolve_ordinals", path=winsock_map, module="ws2_32", limit=2)
    data = result["data"]
    assert data["results"]["total"] == 4 == data["entry_count"] + data["candidate_count"]
    assert [row["ordinal"] for row in data["results"]["items"]] == [3, 23]
    assert result["meta"]["truncated"] is True
    folded = call(registry_or, "resolve_ordinals", path=winsock_map, module="ws2_32", ordinals=[30])
    row = folded["data"]["results"]["items"][0]
    assert row == {"ordinal": 30, "name": None, "candidates": ["SynthFoldA", "SynthFoldB"], "origin": "winsock.json"}
    assert folded["warnings"] == []


def test_resolve_ordinals_in_an_import_library_or_def_file(registry_or, tmp_path):
    lib = write(tmp_path, "contoso.lib", build_import_library())
    x86 = call(registry_or, "resolve_ordinals", path=lib, ordinals=[7, 3], arch="x86")  # one module: no module needed
    assert x86["ok"] is True, x86["error"]
    data = x86["data"]
    assert data["kind"] == "import_library" and data["module"] == "contoso" and data["arches"] == ["x86", "x64"]
    assert [(row["ordinal"], row["name"]) for row in data["results"]["items"]] == [(7, "ContosoInit"), (3, None)]
    assert any("1 ordinal(s) of contoso are not in contoso.lib for x86: 3" in w for w in x86["warnings"])
    neutral = call(registry_or, "resolve_ordinals", path=lib, ordinals=[7])
    assert neutral["data"]["results"]["items"][0]["name"] is None  # the library has per-architecture tables only
    assert any("tables for contoso for x86/x64 only" in w for w in neutral["warnings"])
    definition = call(registry_or, "resolve_ordinals", path=write(tmp_path, "contoso.def", DEF_TEXT))
    assert definition["data"]["kind"] == "module_definition" and definition["data"]["arches"] == ["any"]
    assert [(row["ordinal"], row["name"]) for row in definition["data"]["results"]["items"]] == [
        (7, "ContosoInit"), (9, "ContosoHidden")]
    nolib = call(registry_or, "resolve_ordinals", path=write(tmp_path, "nolib.def", b"EXPORTS\n  Foo @3\n"),
                 module="bar.dll")
    assert nolib["data"]["module"] == "bar" and nolib["data"]["results"]["items"][0]["name"] == "Foo"


def test_resolve_ordinals_honest_and_invalid(registry_or, tmp_path, tiny_pe, winsock_map):
    unknown = call(registry_or, "resolve_ordinals", path=winsock_map, module="contoso.dll", ordinals=[1])
    assert unknown["ok"] is True and unknown["data"]["has_map"] is False and unknown["data"]["arches"] == []
    assert unknown["data"]["module"] == "contoso" and unknown["data"]["results"]["items"][0]["name"] is None
    assert any("has no table for contoso; it covers oleaut32/ws2_32" in w for w in unknown["warnings"])
    several = call(registry_or, "resolve_ordinals", path=winsock_map)
    assert several["error"]["code"] == "invalid_input" and "oleaut32/ws2_32" in several["error"]["message"]
    assert "pass module" in several["error"]["message"]
    empty = call(registry_or, "resolve_ordinals", path=write(tmp_path, "empty.lib", b"!<arch>\n"), ordinals=[1])
    assert empty["ok"] is True and empty["data"]["module"] is None and empty["data"]["has_map"] is False
    assert empty["data"]["results"]["items"] == [{"ordinal": 1, "name": None, "candidates": None, "origin": None}]
    assert any("no ordinal tables" in w for w in empty["warnings"])
    image = call(registry_or, "resolve_ordinals", path=tiny_pe)
    assert image["error"]["code"] == "unsupported_binary" and "list_exports" in image["error"]["message"]
    assert call(registry_or, "resolve_ordinals", module="ws2_32")["error"]["code"] == "invalid_input"  # no path
    invalid = [{"module": "ws2_32", "arch": "sparc"}, {"module": "\x01"}, {"module": "ws2_32", "ordinals": [70000]}]
    for arguments in invalid:
        result = call(registry_or, "resolve_ordinals", path=winsock_map, **arguments)
        assert result["error"]["code"] == "invalid_input", arguments
    nothing = call(registry_or, "resolve_ordinals", path=winsock_map, module="ws2_32", ordinals=[])
    assert nothing["data"]["results"]["total"] == 0


# ---------------------------------------------------------------------------------------------- real binaries


SYSTEM32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")


@requires_real_binaries
@pytest.mark.skipif(sys.platform != "win32", reason="Windows system binaries")
def test_real_notepad_lists_its_imports_by_ordinal(plugin_registry):
    registry = plugin_registry(PLUGIN, allowed_roots=(SYSTEM32,))
    result = call(registry, "resolve_imports", path=os.path.join(SYSTEM32, "notepad.exe"), limit=1000)
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["image"]["arch"] == "x64" and data["image"]["pe32_plus"] is True
    assert data["counts"]["by_name"] > 100
    # No maps are bundled: without a DLL or map file every import by ordinal is listed and stays unresolved.
    assert data["summary"]["resolved"] == 0 and data["sources"] == []
    assert all(row["status"] == "unresolved" for row in data["imports"]["items"])
    exports = call(registry, "list_exports", path=os.path.join(SYSTEM32, "notepad.exe"))
    assert exports["ok"] is True and exports["data"]["present"] is False  # an executable exports nothing
    assert call(registry, "parse_map", path=os.path.join(SYSTEM32, "notepad.exe"))["error"]["code"] == "unsupported_binary"
    assert call(registry, "resolve_ordinals", path=os.path.join(SYSTEM32, "notepad.exe"))["error"]["code"] == \
        "unsupported_binary"


@requires_real_binaries
@pytest.mark.skipif(sys.platform != "win32", reason="Windows system binaries")
def test_real_cmd_resolves_its_delay_loaded_wldp_ordinals_with_the_dll(plugin_registry):
    registry = plugin_registry(PLUGIN, allowed_roots=(SYSTEM32,))
    result = call(registry, "resolve_imports", path=os.path.join(SYSTEM32, "cmd.exe"),
                  dll_path=os.path.join(SYSTEM32, "wldp.dll"), limit=1000)
    assert result["ok"] is True, result["error"]
    rows = [row for row in result["data"]["imports"]["items"] if row["module"] == "wldp"]
    for row in rows:  # cmd.exe delay-loads wldp.dll by ordinal; the DLL's own export table names the imports
        assert row["delayed"] is True
        if row["status"] == "resolved":
            assert row["origin"] == "wldp.dll" and row["new_name"].startswith("Wldp")
    assert result["data"]["sources"][0]["kind"] == "dll" and result["data"]["sources"][0]["name"] == "wldp.dll"


@requires_real_binaries
@pytest.mark.skipif(sys.platform != "win32", reason="Windows system binaries")
def test_real_ws2_32_exports_name_its_ordinals(plugin_registry):
    registry = plugin_registry(PLUGIN, allowed_roots=(SYSTEM32,))
    result = call(registry, "list_exports", path=os.path.join(SYSTEM32, "ws2_32.dll"), limit=5000)
    assert result["ok"] is True, result["error"]
    names = {row["ordinal"]: row["name"] for row in result["data"]["exports"]["items"] if row["name"]}
    assert names[23] == "socket" and names[115] == "WSAStartup"
    assert result["data"]["codeview"] is not None
    app = call(registry, "resolve_imports", path=os.path.join(SYSTEM32, "cmd.exe"),
               dll_path=os.path.join(SYSTEM32, "ws2_32.dll"))
    assert app["ok"] is True, app["error"]
