"""pdb-export adapter tests (need a pdb-export checkout: see conftest.PLUGIN_ROOTS).

The PDB files are written in the test by the plugin's own pure-stdlib writer (``pdb_export.core.write_pdb``)
from a small synthetic model: five functions (one file-static, one that does not return, one with a decorated
public name, one whose parameter names no type), six variables and every kind of type the writer describes
(structures with bit-fields, a union, a class with a base class, enumerations, typedefs, an array, pointers, a
forward declaration and function types).  The PE images are laid out here from the PE/COFF format description.
No compiler, linker or third-party file contributed a byte.
"""

from __future__ import annotations

import inspect
import json
import os
import re
import struct
import uuid

import pytest
from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REQUIRE_PLUGINS, TINY_PE
from fixtures.builders import build_elf_header
from realbin import requires_real_binaries, system_binaries

from bn_orchestrator import loader, plugins
from bn_orchestrator.adapters import pdb_export as adapter
from bn_orchestrator.adapters.base import RAW_BYTES, StrictValidator, ToolSpec
from bn_orchestrator.config import Config
from bn_orchestrator.manifest import validate_fragment
from bn_orchestrator.registry import Registry

PLUGIN = "pdb-export"
PARSE = "pdb-export.parse_pdb"
FUNCTIONS = "pdb-export.list_functions"
VARIABLES = "pdb-export.list_variables"
PUBLICS = "pdb-export.list_publics"
TYPES = "pdb-export.list_types"
TYPEDEFS = "pdb-export.list_typedefs"
DECODE = "pdb-export.decode_type"
IDENTIFY = "pdb-export.identify_image"
PDB_TOOLS = (PARSE, FUNCTIONS, VARIABLES, PUBLICS, TYPES, TYPEDEFS, DECODE)
TOOL_NAMES = PDB_TOOLS + (IDENTIFY,)
#: A made-up GUID, shared by the PDB and the PE image built below (they belong together).
GUID = uuid.UUID("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0")
GUID_TEXT = "0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0"


# ---------------------------------------------------------------------------
# fixtures and helpers
# ---------------------------------------------------------------------------


def _require_checkout() -> None:
    if plugins.PluginManager(PLUGIN_ROOTS).package_dir(PLUGIN) is None:
        message = "plugin checkout not found: pdb-export (set BN_EXTENSIONS_PATH)"
        if REQUIRE_PLUGINS:
            pytest.fail(message)
        pytest.skip(message)


@pytest.fixture
def pdb_registry(tmp_path):
    """A registry of exactly the pdb-export tools over the real plugin checkout (skips without one, fails on CI)."""

    def build(**overrides) -> Registry:
        _require_checkout()
        settings = dict(extension_paths=PLUGIN_ROOTS, allowed_roots=(FIXTURES_DIR, str(tmp_path)),
                        include_timing=False)
        settings.update(overrides)
        config = Config(**settings)
        plugins.configure(config.extension_paths)
        return Registry(adapter.TOOLS, config)

    return build


_FIXTURE_MANAGER = []


def core(module: str = ""):
    """A core module of the local checkout, for building fixtures (one manager, so the classes agree)."""
    _require_checkout()
    if not _FIXTURE_MANAGER:
        _FIXTURE_MANAGER.append(plugins.PluginManager(PLUGIN_ROOTS))
    return _FIXTURE_MANAGER[0].import_core(PLUGIN, "pdb_export", module)


def build_pdb(level: str = "types", *, far: bool = False) -> bytes:
    """A PDB written by the plugin's own writer from a small synthetic model (see the module docstring)."""
    c = core()
    kind, info, member, enumerator = c.TypeKind, c.TypeInfo, c.Member, c.Enumerator
    types = [
        info("int", kind.SIGNED, 4, "int"),
        info("unsigned int", kind.UNSIGNED, 4, "unsigned int"),
        info("char", kind.CHAR, 1, "char"),
        info("uint64_t", kind.UNSIGNED, 8, "uint64_t"),
        info("char const", kind.MODIFIER, target="char", const=True),
        info("char const*", kind.POINTER, 8, target="char const"),
        info("struct point", kind.STRUCT, 8, "point", members=(member("x", 0, "int"), member("y", 4, "int"))),
        info("struct point*", kind.POINTER, 8, target="struct point"),
        info("struct flags", kind.STRUCT, 8, "flags", members=(
            member("a", 0, "unsigned int", 3, 0), member("b", 0, "unsigned int", 5, 3), member("d", 4, "int"))),
        info("union number", kind.UNION, 8, "number", members=(member("i", 0, "int"), member("raw", 0, "uint64_t"))),
        info("class shape", kind.CLASS, 16, "shape", members=(
            member(None, 0, "struct point", base_class=True), member("radius", 8, "int"))),
        info("enum color", kind.ENUM, 4, "color", target="int", enumerators=(
            enumerator("RED", 1), enumerator("NEG", -3), enumerator("BIG", 0x12345678))),
        info("enum huge", kind.ENUM, 8, "huge", target="uint64_t", enumerators=(enumerator("H", (1 << 63) + 5),)),
        info("int[4]", kind.ARRAY, 16, target="int", count=4),
        info("point_t", kind.TYPEDEF, name="point_t", target="struct point"),
        info("DWORD", kind.TYPEDEF, name="DWORD", target="unsigned int"),
        info("struct opaque", kind.STRUCT, name="opaque", declaration=True),
        info("struct opaque*", kind.POINTER, 8, target="struct opaque"),
        info("int(int, int)", kind.FUNCTION, target="int", params=("int", "int")),
        info("void(struct point*, char const*)", kind.FUNCTION, params=("struct point*", "char const*")),
        info("int(missing)", kind.FUNCTION, target="int", params=("no such type",)),
    ]
    data = [
        c.DataSymbol("g_counter", 0x3000, "int"),
        c.DataSymbol("g_origin", 0x3008, "point_t"),
        c.DataSymbol("g_static", 0x3010, "DWORD", local=True),
        c.DataSymbol("g_untyped", 0x3018),
        c.DataSymbol("g_table", 0x3020, "int[4]"),
        c.DataSymbol("g_opaque", 0x3040, "struct opaque*"),
    ]
    if far:  # a structure whose size and member offset lie beyond 2**53 (the writer records them faithfully)
        types.append(info("struct far", kind.STRUCT, (1 << 60) + 4, "far", members=(member("v", 1 << 60, "int"),)))
        data.append(c.DataSymbol("g_far", 0x3080, "struct far"))
    functions = (
        c.Function("add", 0x1000, 0x20, "int(int, int)", param_names=("a", "b")),
        c.Function("Greeter::greet", 0x1020, 0x30, "void(struct point*, char const*)",
                   public_name="?greet@Greeter@@QEAAXPEAUpoint@@PEBD@Z", param_names=("p",)),
        c.Function("helper", 0x1060, 0x10, "int(int, int)", local=True),
        c.Function("odd", 0x1070, 0x10, "int(missing)", param_names=("m",)),
        c.Function("fatal", 0x1080, 0x10, noreturn=True),
    )
    sections = (c.Section(".text", 0x1000, 0x800, 0x60000020), c.Section(".rdata", 0x2000, 0x400, 0x40000040),
                c.Section(".data", 0x3000, 0x200, 0xC0000040))
    model = c.PdbModel(GUID, 3, 0x8664, sections, functions, tuple(data), tuple(types), signature=0x5F000000,
                       module_name="demo.obj")
    return c.write_pdb(model, level).data


def build_pe(*, plus: bool = True, machine: int = 0x8664, signature: bytes = b"RSDS", age: int = 3,
             pdb_path: bytes = b"C:\\build\\demo.pdb", debug: bool = True, sections: int = 1,
             magic: int | None = None) -> bytes:
    """A 1 KiB PE image: headers, one .rdata section (RVA 0x1000, file offset 0x200) holding the debug directory,
    whose one CodeView entry points at the record at file offset 0x220 (GUID GUID, the given age and path)."""
    data = bytearray(0x400)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x40)  # e_lfanew
    optional_size = (112 if plus else 96) + 16 * 8
    data[0x40:0x44] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 0x44, machine, sections, 0x5F000000, 0, 0, optional_size, 0x22)
    optional = 0x58
    struct.pack_into("<H", data, optional, magic if magic is not None else (0x20B if plus else 0x10B))
    if plus:
        struct.pack_into("<Q", data, optional + 24, 0x140000000)  # ImageBase (PE32+)
    else:
        struct.pack_into("<I", data, optional + 28, 0x400000)  # ImageBase (PE32)
    directories = optional + (108 if plus else 92)
    struct.pack_into("<I", data, directories, 16)  # NumberOfRvaAndSizes
    record = signature + GUID.bytes_le + struct.pack("<I", age) + pdb_path + b"\0"
    if debug:
        struct.pack_into("<II", data, directories + 4 + 6 * 8, 0x1000, 28)  # data directory 6: the debug directory
    table = optional + optional_size
    struct.pack_into("<8sIIIIIIHHI", data, table, b".rdata", 0x200, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x40000040)
    # IMAGE_DEBUG_DIRECTORY: Characteristics, TimeDateStamp, versions, Type=CODEVIEW, SizeOfData, RVA, file offset
    struct.pack_into("<IIHHIIII", data, 0x200, 0, 0, 0, 0, 2, len(record), 0x1020, 0x220)
    data[0x220:0x220 + len(record)] = record
    return bytes(data)


def write(tmp_path, name: str, data: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


@pytest.fixture
def pdb_path(tmp_path) -> str:
    return write(tmp_path, "demo.pdb", build_pdb())


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def code(result) -> str:
    assert result["ok"] is False and result["data"] is None
    return result["error"]["code"]


def arguments_for(name: str, path: str) -> dict:
    return {"path": path, "name": "flags"} if name == DECODE else {"path": path}


# ---------------------------------------------------------------------------
# the specs, the schemas and the manifest
# ---------------------------------------------------------------------------


def test_tool_specs_are_valid_and_documented():
    assert [spec.name for spec in adapter.TOOLS] == list(TOOL_NAMES)
    for spec in adapter.TOOLS:
        assert isinstance(spec, ToolSpec) and spec.plugin == PLUGIN and len(spec.name) <= 40
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) == set(spec.data_schema["properties"])
        assert spec.input_schema["additionalProperties"] is False and spec.input_schema["required"] == ["path"]
        for argument in spec.input_schema["properties"].values():
            assert argument["description"].strip()
        assert spec.requirement == RAW_BYTES and spec.bn_sources == ()
        text = (spec.title + spec.description + json.dumps(spec.input_schema, ensure_ascii=False)
                + json.dumps(spec.data_schema, ensure_ascii=False))
        assert text.isascii() and "\u2014" not in text and "\u2013" not in text
    assert adapter.PLUGIN_ID == PLUGIN and adapter.PACKAGE == plugins.KNOWN_PLUGINS[PLUGIN] == "pdb_export"


def _undocumented(schema, where):
    """Places in a data schema where a property is not typed and described, or an array has no typed items."""
    found = []
    for name, value in schema.get("properties", {}).items():
        if not ("type" in value or "enum" in value) or not value.get("description", "").strip():
            found.append(f"{where}.{name}")
        found += _undocumented(value, f"{where}.{name}")
    items = schema.get("items")
    if isinstance(schema.get("type"), str) and schema["type"] == "array" or "items" in schema:
        if not isinstance(items, dict) or not ("type" in items or "enum" in items):
            found.append(f"{where}[]")
        else:
            found += _undocumented(items, f"{where}[]")
    return found


def test_every_data_schema_is_complete():
    """Every property of every output is typed and described, and every list has a typed item shape."""
    for spec in adapter.TOOLS:
        assert _undocumented(spec.data_schema, spec.name) == []
        pages = [value for value in spec.data_schema["properties"].values()
                 if "next_offset" in value.get("required", [])]
        for page in pages:  # pages document their own fields too
            assert set(page["properties"]) == set(page["required"])


def test_the_kinds_and_caps_agree_with_the_core():
    _require_checkout()
    cv, reader = core("codeview"), core("reader")
    assert set(adapter._tag_kinds(cv)) == set(cv.TAG_LEAVES)
    assert sorted(adapter._tag_kinds(cv).values()) == sorted(adapter.TAG_KINDS)
    # every field-list entry kind the reader decodes (its _read_field_list), except the LF_INDEX continuation
    decoded = set(re.findall(r"cv\.(LF_[A-Z0-9]+)", inspect.getsource(reader._read_field_list))) - {"LF_INDEX"}
    assert {getattr(cv, name) for name in decoded} == set(adapter._member_kinds(cv))
    assert sorted(adapter._member_kinds(cv).values()) == sorted(adapter.MEMBER_KINDS)
    # the kinds decode_type reports: the core's TypeKind values, plus the few the CodeView records add
    type_kinds = {item.value for item in core().TypeKind}
    assert set(adapter.TYPE_KINDS) - type_kinds == {"interface", "basic", "bitfield", "other"}
    assert set(adapter._record_kinds(cv).values()) <= set(adapter.TYPE_KINDS)
    assert set(adapter._record_kinds(cv)).isdisjoint(cv.TAG_LEAVES)
    # the caps are the core's own
    assert adapter.MAX_SECTIONS == core("identity").MAX_PE_SECTIONS
    assert adapter.MAX_NAMED_STREAMS == reader.MAX_NAMED_STREAMS
    assert adapter.MAX_PARAMETERS == core("models").MAX_PARAMETERS
    assert adapter.FEATURE_NAMES[core("info").FEATURE_VC140] == "vc140"
    magic = core("msf").MSF_MAGIC  # the MSF 2.0 check can never catch an MSF 7.0 file
    assert not magic.startswith(adapter.PDB20_SIGNATURE) and not adapter.PDB20_SIGNATURE.startswith(magic)
    # the machine names are the ones orchestrator.file_info reports
    assert adapter.MACHINE_NAMES == loader._PE_MACHINES


def test_manifest_fragment_lists_exactly_the_tools():
    path = os.path.join(os.path.dirname(adapter.__file__), "..", "manifest", "pdb-export.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw and not raw.startswith(b"\xef\xbb\xbf") and raw.endswith(b"\n")
    fragment = validate_fragment(json.loads(raw.decode("utf-8")), "pdb-export.json")
    listed = [(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]]
    assert listed == [(spec.name, spec.requirement, spec.bn_sources) for spec in adapter.TOOLS]
    assert fragment["source"] == {"repo": "y637F9QQ2x/pdb-export", "ref": "1.0.0"}
    note = fragment["note"]
    assert note.isascii() and "live-Binary-Ninja only and not exposed" in note and "write_pdb" in note
    for verb in (spec.verb for spec in adapter.TOOLS):
        assert verb in note, verb


def test_missing_plugin_still_lists_the_tools(tmp_path):
    plugins.configure(())
    registry = Registry(adapter.TOOLS, Config(allowed_roots=(str(tmp_path),), include_timing=False))
    pdb = write(tmp_path, "x.pdb", b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0" + bytes(64))
    image = write(tmp_path, "x.exe", build_pe())
    for name in TOOL_NAMES:
        assert registry.get(name) is not None
        result = registry.dispatch(name, arguments_for(name, image if name == IDENTIFY else pdb))
        assert code(result) == "plugin_unavailable", name


# ---------------------------------------------------------------------------
# conformance: every tool's output validates against its data_schema
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", TOOL_NAMES)
def test_conformance_output_matches_the_data_schema(pdb_registry, tmp_path, name):
    registry = pdb_registry()
    path = write(tmp_path, "demo.exe", build_pe()) if name == IDENTIFY else write(tmp_path, "demo.pdb", build_pdb())
    data = ok(registry.dispatch(name, arguments_for(name, path)))
    StrictValidator(registry.get(name).data_schema).validate(data)  # the registry enforces it too; assert it here


# ---------------------------------------------------------------------------
# the PDB tools on the synthetic PDB
# ---------------------------------------------------------------------------


def test_parse_pdb_summarizes_the_pdb(pdb_registry, pdb_path):
    result = pdb_registry().dispatch(PARSE, {"path": pdb_path})
    data = ok(result)
    assert data["file"]["name"] == "demo.pdb" and data["file"]["size"] == os.path.getsize(pdb_path)
    assert data["msf"]["block_size"] == 4096 and data["msf"]["blocks"] * 4096 == data["file"]["size"]
    assert data["msf"]["streams"] == 12
    assert data["guid"] == GUID_TEXT and data["age"] == 3 and data["dbi_age"] == 3
    assert data["signature"] == 0x5F000000 and data["version"] == 20000404
    assert data["machine"] == {"value": "0x8664", "name": "x86_64"}
    assert data["named_streams"] == [{"name": "/names", "stream": 5}]
    assert data["features"] == [{"code": 20140508, "name": "vc140"}]
    assert data["counts"] == {"modules": 1, "functions": 5, "variables": 5, "publics": 11, "types": 6, "typedefs": 8,
                              "type_records": data["counts"]["type_records"], "id_records": 0, "procedure_refs": 5,
                              "unresolved_procedure_refs": 0}
    assert data["counts"]["type_records"] > 20
    assert data["section_count"] == 3
    assert data["sections"][0] == {"name": ".text", "virtual_address": "0x1000", "virtual_size": 0x800,
                                   "characteristics": "0x60000020"}
    assert data["budget_cuts"] == [] and result["warnings"] == [] and result["meta"]["truncated"] is False


def test_list_functions(pdb_registry, pdb_path):
    data = ok(pdb_registry().dispatch(FUNCTIONS, {"path": pdb_path}))
    assert data["count"] == 5
    rows = {row["name"]: row for row in data["functions"]["items"]}
    assert [row["name"] for row in data["functions"]["items"]] == ["add", "Greeter::greet", "helper", "odd", "fatal"]
    add = rows["add"]
    assert add["rva"] == "0x1000" and add["length"] == 0x20 and add["type"] == "int (int, int)"
    assert add["type_index"].startswith("0x1") and add["param_count"] == 2
    assert add["params"] == [{"name": "a", "type": "int"}, {"name": "b", "type": "int"}]
    assert add["local"] is False and add["noreturn"] is False and add["flags"] == "0x0"
    greet = rows["Greeter::greet"]
    assert greet["params"] == [{"name": "p", "type": "struct point *"}, {"name": "arg2", "type": "char const *"}]
    assert rows["helper"]["local"] is True
    assert rows["odd"]["params"] == [{"name": "m", "type": None}]  # the parameter's type was not described
    fatal = rows["fatal"]
    assert fatal["noreturn"] is True and fatal["flags"] == "0x8"
    assert fatal["type"] is None and fatal["type_index"] is None and fatal["params"] == []


def test_list_functions_pages_and_filters(pdb_registry, pdb_path):
    registry = pdb_registry()
    result = registry.dispatch(FUNCTIONS, {"path": pdb_path, "limit": 2})
    page = ok(result)["functions"]
    assert page["returned"] == 2 and page["total"] == 5 and page["next_offset"] == 2
    assert result["meta"]["truncated"] is True
    second = ok(registry.dispatch(FUNCTIONS, {"path": pdb_path, "offset": 2, "limit": 2}))["functions"]
    assert [row["name"] for row in second["items"]] == ["helper", "odd"]
    filtered = ok(registry.dispatch(FUNCTIONS, {"path": pdb_path, "name_contains": "GREET"}))
    assert filtered["count"] == 5 and [row["name"] for row in filtered["functions"]["items"]] == ["Greeter::greet"]


def test_list_variables(pdb_registry, pdb_path):
    data = ok(pdb_registry().dispatch(VARIABLES, {"path": pdb_path}))
    assert data["count"] == 5  # g_untyped has no type, so it has only a public symbol
    rows = {row["name"]: row for row in data["variables"]["items"]}
    assert rows["g_counter"] == {"name": "g_counter", "rva": "0x3000", "type": "int", "type_index": "0x74",
                                 "local": False}
    assert rows["g_origin"]["type"] == "struct point" and rows["g_static"]["local"] is True
    assert rows["g_static"]["type"] == "unsigned int"  # DWORD, written as what it names
    assert rows["g_table"]["type"] == "int[4]" and rows["g_opaque"]["type"] == "struct opaque *"
    only = ok(pdb_registry().dispatch(VARIABLES, {"path": pdb_path, "name_contains": "table"}))["variables"]
    assert [row["name"] for row in only["items"]] == ["g_table"]


def test_list_publics(pdb_registry, pdb_path):
    data = ok(pdb_registry().dispatch(PUBLICS, {"path": pdb_path}))
    assert data["count"] == 11
    items = data["publics"]["items"]
    rvas = [int(item["rva"], 16) for item in items]
    assert rvas == sorted(rvas)
    rows = {item["name"]: item for item in items}
    greet = rows["?greet@Greeter@@QEAAXPEAUpoint@@PEBD@Z"]
    assert greet == {"name": "?greet@Greeter@@QEAAXPEAUpoint@@PEBD@Z", "rva": "0x1020", "section": 1,
                     "offset": "0x20", "function": True, "flags": "0x2"}
    assert rows["g_untyped"]["function"] is False and rows["g_untyped"]["section"] == 3
    assert rows["g_untyped"]["rva"] == "0x3018" and rows["g_untyped"]["offset"] == "0x18"


def test_list_types(pdb_registry, pdb_path):
    data = ok(pdb_registry().dispatch(TYPES, {"path": pdb_path}))
    assert data["count"] == 6
    items = data["types"]["items"]
    assert [item["name"] for item in items] == ["color", "flags", "huge", "number", "point", "shape"]
    rows = {item["name"]: item for item in items}
    assert rows["point"]["kind"] == "struct" and rows["point"]["size"] == 8 and rows["point"]["member_count"] == 2
    assert rows["number"]["kind"] == "union" and rows["shape"]["kind"] == "class" and rows["shape"]["size"] == 16
    assert rows["color"] == {"name": "color", "kind": "enum", "type_index": rows["color"]["type_index"], "size": 4,
                             "member_count": 3}
    assert rows["huge"]["size"] == 8  # an enumeration's size is its underlying type's
    page = ok(pdb_registry().dispatch(TYPES, {"path": pdb_path, "name_contains": "O", "limit": 1}))["types"]
    assert page["total"] == 2 and [item["name"] for item in page["items"]] == ["color"]  # color and point


def test_list_typedefs(pdb_registry, pdb_path):
    data = ok(pdb_registry().dispatch(TYPEDEFS, {"path": pdb_path}))
    assert data["count"] == 8
    rows = {item["name"]: item for item in data["typedefs"]["items"]}
    assert rows["DWORD"] == {"name": "DWORD", "type_index": "0x75", "type": "unsigned int", "size": 4}
    assert rows["point_t"]["type"] == "struct point" and rows["point_t"]["size"] == 8
    assert rows["point"]["type_index"] == rows["point_t"]["type_index"]  # the writer names each type by its own name
    assert [item["name"] for item in data["typedefs"]["items"]] == sorted(rows)
    only = ok(pdb_registry().dispatch(TYPEDEFS, {"path": pdb_path, "name_contains": "dword"}))["typedefs"]
    assert [item["name"] for item in only["items"]] == ["DWORD"]


# ---------------------------------------------------------------------------
# decode_type
# ---------------------------------------------------------------------------


def decode(registry, path, **arguments):
    return registry.dispatch(DECODE, dict(arguments, path=path))


def test_decode_a_structure_with_bit_fields(pdb_registry, pdb_path):
    data = ok(decode(pdb_registry(), pdb_path, name="flags"))
    assert data["name"] == "flags" and data["kind"] == "struct" and data["type"] == "struct flags"
    assert data["size"] == 8 and data["definition"]["name"] == "flags" and data["definition"]["member_count"] == 3
    assert data["definition"]["type_index"] == data["type_index"] and data["definition"]["underlying"] is None
    members = data["members"]["items"]
    assert members[0] == {"kind": "member", "name": "a", "offset": 0, "type": "unsigned int", "bit_position": 0,
                          "bit_size": 3, "value": None}
    assert (members[1]["bit_position"], members[1]["bit_size"]) == (3, 5)
    assert members[2] == {"kind": "member", "name": "d", "offset": 4, "type": "int", "bit_position": None,
                          "bit_size": None, "value": None}


def test_decode_a_class_union_and_enumerations(pdb_registry, pdb_path):
    registry = pdb_registry()
    shape = ok(decode(registry, pdb_path, name="shape"))
    assert shape["kind"] == "class" and [member["kind"] for member in shape["members"]["items"]] == [
        "base_class", "member"]
    base = shape["members"]["items"][0]
    assert base["name"] is None and base["offset"] == 0 and base["type"] == "struct point"
    number = ok(decode(registry, pdb_path, name="number"))
    assert number["kind"] == "union" and [m["name"] for m in number["members"]["items"]] == ["i", "raw"]
    assert number["members"]["items"][1]["type"] == "unsigned __int64"
    color = ok(decode(registry, pdb_path, name="color"))
    assert color["kind"] == "enum" and color["size"] == 4 and color["definition"]["underlying"] == "int"
    assert [(m["kind"], m["name"], m["value"]) for m in color["members"]["items"]] == [
        ("enumerator", "RED", 1), ("enumerator", "NEG", -3), ("enumerator", "BIG", 0x12345678)]
    result = decode(registry, pdb_path, name="huge")
    assert ok(result)["members"]["items"][0]["value"] == str((1 << 63) + 5)  # beyond 2**53: a decimal string
    assert any("decimal strings" in warning for warning in result["warnings"])


def test_decode_typedef_names(pdb_registry, pdb_path):
    registry = pdb_registry()
    point_t = ok(decode(registry, pdb_path, name="point_t"))
    assert point_t["name"] == "point_t" and point_t["kind"] == "typedef" and point_t["type"] == "struct point"
    assert point_t["definition"]["name"] == "point" and point_t["members"]["total"] == 2
    dword = ok(decode(registry, pdb_path, name="DWORD"))
    assert dword["kind"] == "typedef" and dword["type"] == "unsigned int" and dword["size"] == 4
    assert dword["definition"] is None and dword["members"]["items"] == [] and dword["members"]["total"] == 0


def test_decode_by_type_index(pdb_registry, pdb_path):
    registry = pdb_registry()
    basic = ok(decode(registry, pdb_path, type_index="0x74"))
    assert basic["kind"] == "basic" and basic["type"] == "int" and basic["size"] == 4 and basic["name"] is None
    pointer = ok(decode(registry, pdb_path, type_index=0x674))  # a built-in pointer: int * (64-bit)
    assert pointer["kind"] == "pointer" and pointer["type"] == "int *" and pointer["size"] == 8
    point = ok(decode(registry, pdb_path, name="point"))["type_index"]
    by_index = ok(decode(registry, pdb_path, type_index=point))
    assert by_index["name"] == "point" and by_index["kind"] == "struct" and by_index["members"]["total"] == 2
    seen = {}
    parsed = ok(registry.dispatch(PARSE, {"path": pdb_path}))
    for index in range(0x1000, 0x1000 + parsed["counts"]["type_records"]):
        result = decode(registry, pdb_path, type_index=index)
        seen.setdefault(ok(result)["kind"], []).append((index, result))
    assert {"struct", "class", "union", "enum", "pointer", "modifier", "array", "function", "bitfield",
            "other"} <= set(seen)
    # a forward reference decodes as the definition it names, or warns when the PDB only declares the type
    forwards = [result for _, result in seen["struct"] if result["data"]["definition"] is None]
    assert len(forwards) == 1 and forwards[0]["data"]["name"] == "opaque"
    assert any("only declares struct opaque" in warning for warning in forwards[0]["warnings"])
    references = [result["data"] for _, result in seen["struct"]
                  if result["data"]["definition"] is not None and
                  result["data"]["definition"]["type_index"] != result["data"]["type_index"]]
    assert references and all(item["members"]["total"] == item["definition"]["member_count"] for item in references)
    assert all(result["data"]["name"] is None for _, result in seen["pointer"])


def test_decode_pages_the_members(pdb_registry, pdb_path):
    result = decode(pdb_registry(), pdb_path, name="flags", limit=1, offset=1)
    page = ok(result)["members"]
    assert page["returned"] == 1 and page["total"] == 3 and page["next_offset"] == 2
    assert page["items"][0]["name"] == "b" and result["meta"]["truncated"] is True


def test_decode_rejects_bad_requests(pdb_registry, pdb_path):
    registry = pdb_registry()
    assert code(decode(registry, pdb_path)) == "invalid_input"
    both = decode(registry, pdb_path, name="point", type_index="0x1000")
    assert code(both) == "invalid_input" and "exactly one of name" in both["error"]["message"]
    unknown = decode(registry, pdb_path, name="opaque")  # only declared: no definition and no typedef
    assert code(unknown) == "invalid_input" and "defines no structure" in unknown["error"]["message"]
    assert unknown["error"]["details"] == {"name": "opaque"}
    for index in ("0x99999", "0x0", "0xfff"):
        missing = decode(registry, pdb_path, type_index=index)
        assert code(missing) == "invalid_input" and "is not a type index of demo.pdb" in missing["error"]["message"]
        assert "its type records are 0x1000 to 0x10" in missing["error"]["message"]
    wide = decode(registry, pdb_path, type_index="9999999999")
    assert code(wide) == "invalid_input" and "type indices are 32-bit" in wide["error"]["message"]
    assert code(decode(registry, pdb_path, type_index="0x123456789")) == "invalid_input"  # the schema's 8 digits


# ---------------------------------------------------------------------------
# a PDB with public symbols only, and one with values beyond 2**53
# ---------------------------------------------------------------------------


def test_a_public_symbols_only_pdb(pdb_registry, tmp_path):
    registry = pdb_registry()
    path = write(tmp_path, "publics.pdb", build_pdb("publics"))
    parsed = ok(registry.dispatch(PARSE, {"path": path}))
    assert parsed["counts"]["publics"] == 11 and parsed["counts"]["functions"] == 0
    assert parsed["counts"]["types"] == parsed["counts"]["type_records"] == parsed["counts"]["typedefs"] == 0
    assert ok(registry.dispatch(FUNCTIONS, {"path": path}))["count"] == 0
    assert ok(registry.dispatch(PUBLICS, {"path": path}))["count"] == 11
    missing = decode(registry, path, type_index="0x1000")
    assert code(missing) == "invalid_input" and "it holds no type records" in missing["error"]["message"]


def test_sizes_and_offsets_beyond_json_are_null(pdb_registry, tmp_path):
    registry = pdb_registry()
    path = write(tmp_path, "far.pdb", build_pdb(far=True))
    types = registry.dispatch(TYPES, {"path": path, "name_contains": "far"})
    assert ok(types)["types"]["items"][0]["size"] is None
    assert any("type sizes" in warning and "reported as null" in warning for warning in types["warnings"])
    typedefs = registry.dispatch(TYPEDEFS, {"path": path, "name_contains": "far"})
    assert ok(typedefs)["typedefs"]["items"][0]["size"] is None
    result = decode(registry, path, name="far")
    data = ok(result)
    assert data["size"] is None and data["members"]["items"][0]["offset"] is None
    assert any("member offsets" in warning for warning in result["warnings"])


# ---------------------------------------------------------------------------
# empty, foreign, old, damaged and oversized files
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", PDB_TOOLS)
def test_empty_file_is_unsupported(pdb_registry, tmp_path, name):
    result = pdb_registry().dispatch(name, arguments_for(name, write(tmp_path, "empty.pdb", b"")))
    assert code(result) == "unsupported_binary" and "is empty" in result["error"]["message"]


def tiny_pe_bytes() -> bytes:
    with open(TINY_PE, "rb") as handle:
        return handle.read()


@pytest.mark.parametrize("content, fragment", [
    (tiny_pe_bytes(), "'pe' data"),
    (build_elf_header(), "'elf' data"),
    (b"just some text, not a program database\n" * 4, "'raw' data"),
])
def test_other_files_are_unsupported(pdb_registry, tmp_path, content, fragment):
    registry = pdb_registry()
    path = write(tmp_path, "other.pdb", content)
    for name in PDB_TOOLS:
        result = registry.dispatch(name, arguments_for(name, path))
        assert code(result) == "unsupported_binary", name
        assert "does not start with the MSF 7.0 signature" in result["error"]["message"] and fragment in \
            result["error"]["message"]


def test_an_msf_2_pdb_is_unsupported(pdb_registry, tmp_path):
    path = write(tmp_path, "old.pdb", b"Microsoft C/C++ program database 2.00\r\n\x1aJG\0\0" + bytes(1024))
    result = pdb_registry().dispatch(PARSE, {"path": path})
    assert code(result) == "unsupported_binary" and "MSF 2.0" in result["error"]["message"]


def test_damaged_pdbs_are_analysis_failed(pdb_registry, tmp_path):
    registry = pdb_registry()
    data = build_pdb()
    truncated = write(tmp_path, "truncated.pdb", data[:8192])  # the super block claims more blocks
    result = registry.dispatch(PARSE, {"path": truncated})
    assert code(result) == "analysis_failed"
    assert "is an MSF 7.0 file, but its PDB streams cannot be read" in result["error"]["message"]
    assert "shorter than its" in result["error"]["message"]
    damaged = bytearray(data)
    struct.pack_into("<I", damaged, 32, 1000)  # an impossible block size
    result = registry.dispatch(FUNCTIONS, {"path": write(tmp_path, "damaged.pdb", bytes(damaged))})
    assert code(result) == "analysis_failed" and "block size" in result["error"]["message"]


def test_a_pdb_beyond_the_document_limit_is_refused(pdb_registry, tmp_path):
    path = write(tmp_path, "big.pdb", build_pdb() + bytes(4096))  # MSF ignores data after its last block
    registry = pdb_registry(max_document_bytes=64 * 1024)
    result = registry.dispatch(PARSE, {"path": path})
    assert code(result) == "limit_exceeded" and "PDB files" in result["error"]["message"]
    assert ok(pdb_registry().dispatch(PARSE, {"path": path}))["counts"]["functions"] == 5


def test_bad_arguments_are_rejected_by_the_schema(pdb_registry, pdb_path):
    registry = pdb_registry()
    assert code(registry.dispatch(FUNCTIONS, {"path": pdb_path, "limit": 0})) == "invalid_input"
    assert code(registry.dispatch(TYPES, {"path": pdb_path, "name_contains": ""})) == "invalid_input"
    assert code(registry.dispatch(PARSE, {"path": pdb_path, "extra": 1})) == "invalid_input"


# ---------------------------------------------------------------------------
# caps and defensive branches: a stand-in for one core function, the rest stays real
# ---------------------------------------------------------------------------


class _Overlay:
    """An object with a few attributes replaced; everything else delegates to the real one."""

    def __init__(self, real, overrides):
        self.__dict__.update(_real=real, _overrides=overrides)

    def __getattr__(self, name):
        overrides = self.__dict__["_overrides"]
        if name in overrides:
            return overrides[name]
        return getattr(self.__dict__["_real"], name)


def stand_in(monkeypatch, module_name: str, **overrides):
    """Replace named attributes of one pdb-export core module as the adapter imports it; return the real module."""
    real_import = plugins.import_core
    real = real_import(PLUGIN, "pdb_export", module_name)
    overlay = _Overlay(real, overrides)

    def fake(plugin_id, pkg, module=""):
        return overlay if module == module_name else real_import(plugin_id, pkg, module)

    monkeypatch.setattr(plugins, "import_core", fake)
    return real


def test_caps_mark_the_result_truncated(pdb_registry, pdb_path, monkeypatch):
    registry = pdb_registry()
    monkeypatch.setattr(adapter, "MAX_FEATURES", 0)
    monkeypatch.setattr(adapter, "MAX_SECTIONS", 1)
    result = registry.dispatch(PARSE, {"path": pdb_path})
    data = ok(result)
    assert data["features"] == [] and len(data["sections"]) == 1 and data["section_count"] == 3
    assert result["meta"]["truncated"] is True
    assert any("feature codes" in warning for warning in result["warnings"])
    assert any("section headers" in warning for warning in result["warnings"])
    monkeypatch.setattr(adapter, "MAX_PARAMETERS", 1)
    result = registry.dispatch(FUNCTIONS, {"path": pdb_path, "name_contains": "add"})
    add = ok(result)["functions"]["items"][0]
    assert add["param_count"] == 2 and add["params"] == [{"name": "a", "type": "int"}]
    assert result["meta"]["truncated"] is True and any("parameter lists" in w for w in result["warnings"])


def test_an_exhausted_budget_is_reported(pdb_registry, pdb_path, monkeypatch):
    registry = pdb_registry()
    real = plugins.import_core(PLUGIN, "pdb_export")

    def read_pdb(data):
        pdb = real.read_pdb(data)
        for kind in pdb.budget.KINDS:  # what the parse left is spent: every query is cut short
            pdb.budget.used[kind] = pdb.budget.allowance[kind]
        return pdb

    stand_in(monkeypatch, "", read_pdb=read_pdb)
    result = registry.dispatch(PARSE, {"path": pdb_path})
    data = ok(result)
    assert "procedures" in data["budget_cuts"] and data["counts"]["functions"] == 0
    assert result["meta"]["truncated"] is True
    assert any("work budget" in warning and "at least" in warning for warning in result["warnings"])
    listed = registry.dispatch(FUNCTIONS, {"path": pdb_path})
    assert ok(listed)["count"] == 0 and listed["meta"]["truncated"] is True


def test_a_failing_query_is_analysis_failed(pdb_registry, pdb_path, monkeypatch):
    registry = pdb_registry()
    real = plugins.import_core(PLUGIN, "pdb_export")

    def functions():
        raise real.ParseError("internal parser error (IndexError: list index out of range)", internal=True)

    stand_in(monkeypatch, "", read_pdb=lambda data: _Overlay(real.read_pdb(data), {"functions": functions}))
    result = registry.dispatch(FUNCTIONS, {"path": pdb_path})
    assert code(result) == "analysis_failed"
    assert "could not answer a query about demo.pdb" in result["error"]["message"]
    assert "IndexError" in result["error"]["message"]


def test_unresolved_procedure_references_are_reported(pdb_registry, pdb_path, monkeypatch):
    registry = pdb_registry()
    real = plugins.import_core(PLUGIN, "pdb_export")

    def read_pdb(data):
        pdb = real.read_pdb(data)
        refs = pdb.procedure_refs() + [{"name": "ghost", "module": 0, "target": None}]
        return _Overlay(pdb, {"procedure_refs": lambda: refs})

    stand_in(monkeypatch, "", read_pdb=read_pdb)
    result = registry.dispatch(PARSE, {"path": pdb_path})
    counts = ok(result)["counts"]
    assert counts["procedure_refs"] == 6 and counts["unresolved_procedure_refs"] == 1
    assert any("point at no function record" in warning for warning in result["warnings"])


# ---------------------------------------------------------------------------
# identify_image
# ---------------------------------------------------------------------------


def test_identify_a_pe32_plus_image(pdb_registry, tmp_path):
    result = pdb_registry().dispatch(IDENTIFY, {"path": write(tmp_path, "demo.exe", build_pe())})
    data = ok(result)
    assert data["machine"] == {"value": "0x8664", "name": "x86_64"} and data["pe32_plus"] is True
    assert data["image_base"] == "0x140000000" and data["timestamp"] == 0x5F000000
    assert data["codeview"] == {"guid": GUID_TEXT, "age": 3, "pdb_path": "C:\\build\\demo.pdb",
                                "pdb_name": "demo.pdb", "symbol_server_key": GUID.hex.upper() + "3"}
    assert data["section_count"] == 1 and data["sections"] == [
        {"name": ".rdata", "virtual_address": "0x1000", "virtual_size": 0x200, "raw_size": 0x200,
         "characteristics": "0x40000040"}]
    assert result["warnings"] == [] and result["meta"]["bytes_read"] == 0x400


def test_the_image_and_its_pdb_match(pdb_registry, tmp_path, pdb_path):
    registry = pdb_registry()
    image = ok(registry.dispatch(IDENTIFY, {"path": write(tmp_path, "demo.exe", build_pe())}))
    pdb = ok(registry.dispatch(PARSE, {"path": pdb_path}))
    assert image["codeview"]["guid"] == pdb["guid"] and image["codeview"]["age"] == pdb["age"] == pdb["dbi_age"]
    assert image["machine"] == pdb["machine"]


def test_identify_a_pe32_image_with_an_unknown_machine(pdb_registry, tmp_path):
    registry = pdb_registry()
    x86 = ok(registry.dispatch(IDENTIFY, {"path": write(tmp_path, "x86.dll", build_pe(plus=False, machine=0x14C))}))
    assert x86["pe32_plus"] is False and x86["image_base"] == "0x400000"
    assert x86["machine"] == {"value": "0x014c", "name": "x86"}
    odd = ok(registry.dispatch(IDENTIFY, {"path": write(tmp_path, "odd.exe", build_pe(machine=0x1234))}))
    assert odd["machine"] == {"value": "0x1234", "name": None}


@pytest.mark.parametrize("image", [
    pytest.param(tiny_pe_bytes, id="no-debug-directory"),
    pytest.param(lambda: build_pe(debug=False), id="debug-directory-unset"),
    pytest.param(lambda: build_pe(signature=b"NB10"), id="nb10-record"),
])
def test_an_image_without_a_codeview_record(pdb_registry, tmp_path, image):
    result = pdb_registry().dispatch(IDENTIFY, {"path": write(tmp_path, "plain.exe", image())})
    data = ok(result)
    assert data["codeview"] is None and data["section_count"] == 1
    assert any("has no CodeView (RSDS) debug record" in warning for warning in result["warnings"])


def test_an_empty_pdb_path_is_null(pdb_registry, tmp_path):
    data = ok(pdb_registry().dispatch(IDENTIFY, {"path": write(tmp_path, "anon.exe", build_pe(pdb_path=b""))}))
    assert data["codeview"]["pdb_path"] is None and data["codeview"]["pdb_name"] is None
    assert data["codeview"]["guid"] == GUID_TEXT


@pytest.mark.parametrize("content", [b"", b"MZ" + bytes(62), build_elf_header(), b"plain text\n"])
def test_identify_refuses_other_formats(pdb_registry, tmp_path, content):
    result = pdb_registry().dispatch(IDENTIFY, {"path": write(tmp_path, "other.bin", content)})
    assert code(result) == "unsupported_binary"


@pytest.mark.parametrize("image, fragment", [
    (lambda: build_pe(magic=0x999), "unknown PE optional header magic"),
    (lambda: build_pe(sections=97), "unsupported PE section table"),
])
def test_identify_reports_a_damaged_image(pdb_registry, tmp_path, image, fragment):
    result = pdb_registry().dispatch(IDENTIFY, {"path": write(tmp_path, "damaged.exe", image())})
    assert code(result) == "analysis_failed"
    assert "has a PE signature but its headers cannot be parsed" in result["error"]["message"]
    assert fragment in result["error"]["message"]


def test_identify_when_the_core_finds_no_pe_header(pdb_registry, tmp_path, monkeypatch):
    registry = pdb_registry()
    stand_in(monkeypatch, "identity", read_pe_image=lambda read, size=None: None)
    result = registry.dispatch(IDENTIFY, {"path": write(tmp_path, "demo.exe", build_pe())})
    assert code(result) == "analysis_failed" and "found no PE header" in result["error"]["message"]


@requires_real_binaries
def test_real_system_binaries(pdb_registry):
    for path in system_binaries():
        registry = pdb_registry(allowed_roots=(os.path.dirname(path),))
        result = registry.dispatch(IDENTIFY, {"path": path})
        with open(path, "rb") as handle:
            magic = handle.read(2)
        if magic != b"MZ":
            assert code(result) == "unsupported_binary", path
            continue
        data = ok(result)
        assert data["section_count"] >= 1
        if data["codeview"] is not None:  # Windows system binaries carry one
            assert re.fullmatch(r"[0-9A-F]{33,40}", data["codeview"]["symbol_server_key"])
            assert data["codeview"]["pdb_name"].lower().endswith(".pdb")
