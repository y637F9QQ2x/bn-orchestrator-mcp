"""symbol-exporter adapter tests (need a symbol-exporter checkout: see the plugin_registry fixture).

All coverage comes from synthetic inputs built here: PE, Mach-O and linker-map files are assembled byte by
byte, ELF symbol files are written by the plugin's own core writer.  The tests that read real system binaries
are gated behind BN_ORCH_REAL_BINARIES and carry no coverage.
"""

from __future__ import annotations

import copy
import json
import os
import struct

import pytest
from conftest import PLUGIN_ROOTS
from fixtures.builders import build_elf_header, build_tiny_pe
from realbin import requires_real_binaries, system_binaries

from bn_orchestrator import plugins
from bn_orchestrator.adapters import symbol_exporter
from bn_orchestrator.adapters.base import StrictValidator, ToolSpec

PLUGIN = "symbol-exporter"
IDENTIFY = "symbol-exporter.identify"
LIST = "symbol-exporter.list_symbols"
MAP = "symbol-exporter.parse_map"
VERIFY = "symbol-exporter.verify_script"
EXPORT = "symbol-exporter.compute_export"
ALL_TOOLS = (IDENTIFY, LIST, MAP, VERIFY, EXPORT)
MANIFEST = os.path.join(os.path.dirname(symbol_exporter.__file__), os.pardir, "manifest", "symbol-exporter.json")
GUID = bytes.fromhex("3a948121747cb385e78fa83b9dae2a69")


# ---------------------------------------------------------------------------
# synthetic inputs
# ---------------------------------------------------------------------------

_FIXTURE_MANAGER = []


def core(module: str):
    """A core module of the local checkout (for building fixtures; call after plugin_registry has skipped/failed).

    One manager for every fixture, so that the modules share their classes (a Symbol of one import is not a
    Symbol of another).
    """
    if not _FIXTURE_MANAGER:
        _FIXTURE_MANAGER.append(plugins.PluginManager(PLUGIN_ROOTS))
    return _FIXTURE_MANAGER[0].import_core(PLUGIN, "symbol_exporter", module)


def rsds_pe(age: int = 1) -> bytes:
    """tiny_pe.bin with a debug directory holding one CodeView (RSDS) record (GUID GUID, the given age)."""
    data = bytearray(build_tiny_pe())
    struct.pack_into("<II", data, 0x58 + 112 + 6 * 8, 0x1010, 28)  # data directory 6 (debug) -> RVA 0x1010
    # IMAGE_DEBUG_DIRECTORY at file offset 0x210: Type=CODEVIEW, SizeOfData, AddressOfRawData, PointerToRawData
    struct.pack_into("<IIHHIIII", data, 0x210, 0, 0, 0, 0, 2, 30, 0x1040, 0x240)
    guid = struct.pack("<IHH", 0x3A948121, 0x747C, 0xB385) + GUID[8:]
    data[0x240:0x240 + 30] = b"RSDS" + guid + struct.pack("<I", age) + b"x.pdb\0"
    return bytes(data)


def damaged_pe() -> bytes:
    """A PE signature followed by an optional header with an unknown magic."""
    data = bytearray(0x200)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x40)
    data[0x40:0x44] = b"PE\0\0"
    struct.pack_into("<H", data, 0x54, 0xF0)  # SizeOfOptionalHeader
    struct.pack_into("<H", data, 0x58, 0x999)  # not 0x10b / 0x20b
    return bytes(data)


def macho(uuid: bool = True, bad_command: bool = False) -> bytes:
    commands = b""
    count = 0
    if uuid:
        commands += struct.pack("<II", 0x1B, 24) + bytes(range(16))
        count += 1
    commands += struct.pack("<II", 0x26, 4 if bad_command else 16) + bytes(8)  # LC_FUNCTION_STARTS-like filler
    count += 1
    return struct.pack("<IiiIIII", 0xFEEDFACF, 0x01000007, 3, 2, count, len(commands), 0) + bytes(4) + commands


def symbol_elf(build_id=None, dwarf=True, huge=False, sections=None) -> bytes:
    """An ELF symbol file written by the plugin's core: main, helper (split in two), g_counter, ns::Widget::run."""
    models = core("models")
    sym, kind = models.Symbol, models.SymbolKind
    symbols = [
        sym("main", 0x1000, 0x40, type_name="int", params=(models.Parameter("argc", "int"),)),
        sym("helper", 0x1040, 0x20, ranges=((0x1040, 0x1060), (0x2000, 0x2010))),
        sym("_ZN2ns6Widget3runEv", 0x1080, 0x10, scope=("ns", "Widget"), debug_name="run",
            linkage_name="_ZN2ns6Widget3runEv"),
        sym("g_counter", 0x4000, 4, kind.OBJECT, type_name="int", binding=models.SymbolBinding.LOCAL),
    ]
    if huge:
        symbols.append(sym("huge_blob", 0x10000, 1 << 60, kind.OBJECT))
    types = [models.TypeInfo("int", 4, models.TypeEncoding.SIGNED)]
    if dwarf:
        return core("dwarf_writer").write_dwarf(symbols, types, "x86_64", 0x400000, build_id=build_id,
                                                sections=sections)
    return core("elf_writer").write_elf_symtab(symbols, "x86_64", 0x400000, build_id=build_id, sections=sections)


MSVC_MAP = """\
 demo

 Timestamp is 5f000000 (Mon Jul  6 00:00:00 2020)

 Preferred load address is 0000000140000000

 Start         Length     Name                   Class
 0001:00000000 00002000H .text                   CODE
 0002:00000000 00001000H .data                   DATA

  Address         Publics by Value              Rva+Base               Lib:Object

 0000:00000000       __ImageBase                0000000140000000     <linker-defined>
 0001:00000000       main                       0000000140001000 f   demo.obj
 0001:00000040       helper                     0000000140001040 f i demo.obj
 0002:00000000       g_counter                  0000000140004000     demo.obj
 0000:00000001       __abs_const                0000000000000001     <absolute>
 0002:00000010       bare_name

 entry point at        0001:00000000

 Static symbols

 0001:00000080       static_fn                  0000000140001080 f   demo.obj
"""

ANALYSIS = {
    "arch": {"name": "x86_64"},
    "image_base": "0x140000000",
    "entry_point": "0x140001000",
    "module_name": "demo.exe",
    "sections": [
        {"name": ".text", "start": "0x140001000", "end": "0x140003000", "kind": "code"},
        {"name": ".data", "start": "0x140004000", "end": "0x140005000", "kind": "data"},
        {"name": ".tbss", "start": "0x140004800", "end": "0x140004900", "kind": "data", "overlay": True},
    ],
    "functions": [
        {"address": "0x140001000", "name": "main", "size": 64, "return_type": "int",
         "parameters": [{"name": "argc", "type": "int"}, {"name": "argv", "type": "char**"}, {}],
         "variadic": True, "noreturn": False, "binding": "global"},
        {"address": 5368713280, "name": "helper", "size": 32,
         "ranges": [{"start": "0x140002000", "end": "0x140002010"}, {"start": "0x140001040", "end": "0x140001050"},
                    {"start": "0x140001050", "end": "0x140001060"}, {"start": "0x140003000", "end": "0x140003000"}]},
        {"address": "0x140001040", "name": "helper_alias", "size": 32, "alias": True, "return_type": "int"},
        {"address": "0x140001080", "name": "_ZN2ns6Widget3runEv", "size": 16, "scope": ["ns", "Widget"],
         "debug_name": "run", "linkage_name": "_ZN2ns6Widget3runEv", "binding": "weak"},
        {"address": "0x140001090", "name": "single_range", "size": 8,
         "ranges": [{"start": "0x140001090", "end": "0x140001098"}]},
        {"address": "0x100", "name": "below_origin"},
        {"address": "0x1400010a0", "name": "bad\u0000name"},
        {"address": "0x1400010b0", "name": "bad_param", "parameters": [{"name": "p\u0000"}]},
    ],
    "data_variables": [
        {"address": "0x140004000", "name": "g_counter", "size": 4, "type": "int", "binding": "local"},
        {"address": "0x140004010", "name": "g_table", "size": 16, "type": "missing_t"},
        {"address": "0x10", "name": "low_data"},
        {"address": "0x140004020", "name": "nul\u0000data"},
    ],
    "types": [
        {"name": "int", "size": 4, "encoding": "signed"},
        {"name": "char", "size": 1, "encoding": "signed_char"},
        {"name": "char*", "size": 8, "encoding": "pointer", "target": "char"},
        {"name": "char**", "size": 8, "encoding": "pointer", "target": "char*"},
        {"name": "struct point", "size": 8, "encoding": "struct",
         "members": [{"name": "x", "offset": 0, "type": "int"}, {"name": "y", "offset": 4, "type": "int",
                                                                  "bit_offset": 32, "bit_size": 3}]},
        {"name": "enum color", "size": 4, "encoding": "enum", "target": "int",
         "enumerators": [{"name": "RED", "value": 0}, {"name": "NEG", "value": -1}]},
        {"name": "int[4]", "size": 16, "encoding": "array", "target": "int", "count": 4},
        {"name": "fn_t", "size": 0, "encoding": "function", "target": "int", "parameters": ["int"], "variadic": True},
        {"name": "struct fwd", "size": 0, "encoding": "struct", "declaration": True},
        {"name": "bad_ptr", "size": 0, "encoding": "pointer"},
    ],
}


def write(tmp_path, name: str, content) -> str:
    path = tmp_path / name
    if isinstance(content, str):
        path.write_text(content, encoding="utf-8", newline="\n")
    else:
        path.write_bytes(content)
    return str(path)


def call(registry, name, **arguments):
    return registry.dispatch(name, arguments)


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def code(result):
    assert result["ok"] is False, result["data"]
    return result["error"]["code"]


@pytest.fixture
def reg(plugin_registry):
    return plugin_registry(PLUGIN)


# ---------------------------------------------------------------------------
# ToolSpecs and manifest
# ---------------------------------------------------------------------------

def test_tool_specs_are_valid():
    assert [spec.name for spec in symbol_exporter.TOOLS] == list(ALL_TOOLS)
    for spec in symbol_exporter.TOOLS:
        assert isinstance(spec, ToolSpec)
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert spec.input_schema["additionalProperties"] is False
        for key in spec.data_schema["required"]:
            assert key in spec.data_schema["required"]
    requirements = {spec.name: spec.requirement for spec in symbol_exporter.TOOLS}
    assert requirements == {IDENTIFY: "raw_bytes", LIST: "raw_bytes", MAP: "raw_bytes", VERIFY: "none",
                            EXPORT: "bn_analysis"}
    assert symbol_exporter.PLUGIN_ID == PLUGIN and symbol_exporter.PACKAGE == "symbol_exporter"


def test_manifest_matches_the_tools():
    with open(MANIFEST, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw and raw.endswith(b"\n")
    document = json.loads(raw.decode("utf-8"))
    assert document["plugin_id"] == PLUGIN and document["package"] == "symbol_exporter"
    assert document["source"] == {"repo": "y637F9QQ2x/symbol-exporter", "ref": "1.0.0"}
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in document["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in symbol_exporter.TOOLS}


def test_tools_are_listed_without_the_plugin(registry, tiny_pe):
    for name in ALL_TOOLS:
        assert registry.get(name) is not None
    assert code(call(registry, IDENTIFY, path=tiny_pe)) == "plugin_unavailable"
    assert code(call(registry, VERIFY, script="", dialect="gdb")) == "plugin_unavailable"
    assert code(call(registry, EXPORT, analysis=ANALYSIS)) == "plugin_unavailable"


def test_clip_text_without_a_line_break():
    text, truncated = symbol_exporter._clip_text("x" * (symbol_exporter.MAX_TEXT_CHARS + 5))
    assert truncated and len(text) == symbol_exporter.MAX_TEXT_CHARS


# ---------------------------------------------------------------------------
# identify
# ---------------------------------------------------------------------------

def test_identify_pe_with_codeview(reg, tmp_path):
    data = ok(call(reg, IDENTIFY, path=write(tmp_path, "rsds.exe", rsds_pe(age=0x1F))))
    assert data["format"] == "pe" and data["matchable"] is True
    assert data["codeview"] == {"guid": "3A948121-747C-B385-E78F-A83B9DAE2A69", "age": 0x1F,
                                "symbol_server_key": "3A948121747CB385E78FA83B9DAE2A691F"}
    assert data["uuid"] == "3A948121-747C-B385-E78F-A83B9DAE2A69-0000001F"
    assert data["gdb_build_id"] == GUID.hex()
    assert data["gdb_build_id_path"] == ".build-id/3a/948121747cb385e78fa83b9dae2a69.debug"
    assert data["elf"] is None and data["file"]["name"] == "rsds.exe"


def test_identify_pe_with_age_zero(reg, tmp_path):
    data = ok(call(reg, IDENTIFY, path=write(tmp_path, "rsds0.exe", rsds_pe(age=0))))
    assert data["codeview"]["age"] == 0 and data["codeview"]["symbol_server_key"].endswith("0")
    assert data["uuid_hex"] == GUID.hex()


def test_identify_pe_without_debug_directory(reg, tiny_pe):
    result = call(reg, IDENTIFY, path=tiny_pe)
    data = ok(result)
    assert data["format"] == "pe" and data["matchable"] is False and data["codeview"] is None
    assert data["uuid"] is None and data["gdb_build_id"] is None
    assert any("CodeView" in warning for warning in result["warnings"])


def test_identify_elf_with_build_id(reg, tmp_path):
    build_id = bytes(range(1, 21))
    data = ok(call(reg, IDENTIFY, path=write(tmp_path, "sym.elf", symbol_elf(build_id=build_id))))
    assert data["format"] == "elf" and data["matchable"] is True
    assert data["gdb_build_id"] == build_id.hex() and data["codeview"] is None
    assert data["elf"] == {"bits": 64, "endianness": "little", "type": "executable", "machine": 62, "flags": "0x0",
                           "osabi": 0, "abi_version": 0}


def test_identify_elf_without_build_id(reg, tmp_path):
    result = call(reg, IDENTIFY, path=write(tmp_path, "plain.elf", build_elf_header(bits=32, little=False,
                                                                                  machine=8, elf_type=99)))
    data = ok(result)
    assert data["elf"]["type"] == "0x63" and data["elf"]["endianness"] == "big" and data["elf"]["bits"] == 32
    assert any("build-id" in warning for warning in result["warnings"])


def test_identify_macho(reg, tmp_path):
    data = ok(call(reg, IDENTIFY, path=write(tmp_path, "a.macho", macho())))
    assert data["format"] == "macho" and data["uuid_hex"] == bytes(range(16)).hex()
    result = call(reg, IDENTIFY, path=write(tmp_path, "b.macho", macho(uuid=False)))
    assert ok(result)["matchable"] is False and any("LC_UUID" in warning for warning in result["warnings"])


@pytest.mark.parametrize("name, content", [
    ("truncated.exe", rsds_pe()[:0x210]),  # the debug directory lies past the end of the file
    ("damaged.exe", damaged_pe()),
    ("garbage.elf", b"\x7fELF\x07\x09" + bytes(10)),
])
def test_identify_malformed_files(reg, tmp_path, name, content):
    result = call(reg, IDENTIFY, path=write(tmp_path, name, content))
    assert code(result) == "analysis_failed"
    assert "cannot be parsed" in result["error"]["message"]


def test_identify_malformed_macho(reg, tmp_path):
    assert code(call(reg, IDENTIFY, path=write(tmp_path, "bad.macho", macho(uuid=False, bad_command=True)))) == "analysis_failed"


@pytest.mark.parametrize("name, content", [
    ("empty.bin", b""), ("text.txt", b"hello world\n"), ("dos.exe", b"MZ" + bytes(62)),
])
def test_identify_refuses_other_formats(reg, tmp_path, name, content):
    assert code(call(reg, IDENTIFY, path=write(tmp_path, name, content))) == "unsupported_binary"


def test_identify_when_the_core_finds_no_header(reg, tiny_pe, monkeypatch):
    real = plugins.import_core

    class NoIdentity:
        @staticmethod
        def read_identity(read, size):
            return None

    def fake(plugin_id, pkg, module=""):
        return NoIdentity if module == "identity" else real(plugin_id, pkg, module)

    real(PLUGIN, "symbol_exporter", "errors")  # warm the cache before patching
    monkeypatch.setattr(plugins, "import_core", fake)
    result = call(reg, IDENTIFY, path=tiny_pe)
    assert code(result) == "analysis_failed" and "no recognisable header" in result["error"]["message"]


# ---------------------------------------------------------------------------
# list_symbols
# ---------------------------------------------------------------------------

def test_list_symbols_of_an_exported_file(reg, tmp_path):
    path = write(tmp_path, "sym.elf", symbol_elf(build_id=b"\x01\x02\x03\x04"))
    result = call(reg, LIST, path=path)
    data = ok(result)
    assert data["elf"]["machine"] == 62 and data["elf"]["type"] == "executable"
    assert data["build_id"] == "01020304"
    assert data["dwarf"]["present"] is True and data["dwarf"]["units"] == 1 and data["dwarf"]["types"] >= 1
    assert data["counts"]["objects"] == 1 and data["counts"]["functions"] >= 3
    names = {item["name"]: item for item in data["symbols"]["items"]}
    main = names["main"]
    assert main["address"] == "0x401000" and main["size"] == 0x40 and main["kind"] == "function"
    assert main["type"] == "int" and main["parameters"] == [{"name": "argc", "type": "int"}]
    assert names["helper"]["ranges"] == [{"start": "0x401040", "size": 32}, {"start": "0x402000", "size": 16}]
    assert names["_ZN2ns6Widget3runEv"]["scope"] == ["ns", "Widget"]
    assert names["g_counter"]["binding"] == "local" and names["g_counter"]["kind"] == "object"
    assert data["section_count"] == len(data["sections"])
    assert data["sections"][0]["flags"] == "-" and data["sections"][0]["type"] == "null"
    assert {section["name"] for section in data["sections"]} >= {".symtab", ".debug_info"}
    assert result["meta"]["truncated"] is False


def test_list_symbols_filters_and_pages(reg, tmp_path):
    path = write(tmp_path, "sym.elf", symbol_elf())
    objects = ok(call(reg, LIST, path=path, kind="object"))
    assert [item["name"] for item in objects["symbols"]["items"]] == ["g_counter"]
    assert objects["counts"]["matched"] == 1
    found = ok(call(reg, LIST, path=path, name_contains="HELP"))
    assert {item["name"] for item in found["symbols"]["items"]} >= {"helper"}
    result = call(reg, LIST, path=path, limit=1)
    page = ok(result)["symbols"]
    assert page["returned"] == 1 and page["next_offset"] == 1 and result["meta"]["truncated"] is True


def test_list_symbols_without_dwarf_and_huge_sizes(reg, tmp_path):
    result = call(reg, LIST, path=write(tmp_path, "huge.elf", symbol_elf(dwarf=False, huge=True)))
    data = ok(result)
    assert data["dwarf"] == {"present": False, "units": 0, "types": 0}
    huge = next(item for item in data["symbols"]["items"] if item["name"] == "huge_blob")
    assert huge["size"] is None
    assert any("2**53-1" in warning for warning in result["warnings"])


def test_list_symbols_caps_the_sections(reg, tmp_path):
    layout = core("layout")
    sections = [layout.Section(f".s{index}", 0x100000 + index * 0x10, 0x100000 + index * 0x10 + 8)
                for index in range(symbol_exporter.MAX_LISTED_SECTIONS + 10)]
    result = call(reg, LIST, path=write(tmp_path, "many.elf", symbol_elf(dwarf=False, sections=sections)))
    data = ok(result)
    assert len(data["sections"]) == symbol_exporter.MAX_LISTED_SECTIONS
    assert data["section_count"] > symbol_exporter.MAX_LISTED_SECTIONS and result["meta"]["truncated"] is True


def test_list_symbols_of_a_stripped_elf(reg, tmp_path):
    result = call(reg, LIST, path=write(tmp_path, "stripped.elf", build_elf_header()))
    data = ok(result)
    assert data["symbols"]["total"] == 0 and data["sections"] == [] and data["build_id"] is None
    assert any("stripped" in warning for warning in result["warnings"])


def test_list_symbols_of_a_truncated_or_garbage_elf(reg, tmp_path):
    full = symbol_elf()
    truncated = call(reg, LIST, path=write(tmp_path, "cut.elf", full[: len(full) // 2]))
    assert code(truncated) == "analysis_failed" and "cannot be read" in truncated["error"]["message"]
    garbage = call(reg, LIST, path=write(tmp_path, "junk.elf", b"\x7fELF\x05" + bytes(59)))
    assert code(garbage) == "analysis_failed"


@pytest.mark.parametrize("name, content", [("empty.bin", b""), ("t.txt", b"text\n"), ("pe.exe", rsds_pe())])
def test_list_symbols_refuses_other_formats(reg, tmp_path, name, content):
    assert code(call(reg, LIST, path=write(tmp_path, name, content))) == "unsupported_binary"


# ---------------------------------------------------------------------------
# parse_map
# ---------------------------------------------------------------------------

def test_parse_an_msvc_map(reg, tmp_path):
    result = call(reg, MAP, path=write(tmp_path, "demo.map", MSVC_MAP))
    data = ok(result)
    assert data["module_name"] == "demo" and data["preferred_base"] == "0x140000000"
    assert data["entry_point"] == {"section": 1, "offset": 0}
    assert data["sections"][0] == {"number": 1, "offset": 0, "length": 0x2000, "name": ".text", "class": "CODE"}
    assert data["counts"] == {"publics": 6, "statics": 1, "functions": 3, "importable": 5, "matched": 7}
    publics = {item["name"]: item for item in data["publics"]["items"]}
    assert publics["main"] == {"name": "main", "section": 1, "offset": 0, "address": "0x140001000", "function": True,
                               "object": "demo.obj", "static": False}
    assert publics["bare_name"]["address"] is None and publics["bare_name"]["object"] is None
    assert publics["static_fn"]["static"] is True


def test_parse_map_filters_and_pages(reg, tmp_path):
    path = write(tmp_path, "demo.map", MSVC_MAP)
    assert [item["name"] for item in ok(call(reg, MAP, path=path, name_contains="COUNTER"))["publics"]["items"]] == [
        "g_counter"]
    result = call(reg, MAP, path=path, limit=2, offset=2)
    page = ok(result)["publics"]
    assert page["returned"] == 2 and page["offset"] == 2 and result["meta"]["truncated"] is True


def test_parse_map_with_sections_only(reg, tmp_path):
    lines = [" Start         Length     Name                   Class"]
    lines += [f" {index + 1:04x}:00000000 00000010H .s{index:<20} DATA"
              for index in range(symbol_exporter.MAX_LISTED_SECTIONS + 3)]
    result = call(reg, MAP, path=write(tmp_path, "sections.map", "\n".join(lines) + "\n"))
    data = ok(result)
    assert data["module_name"] is None and data["preferred_base"] is None and data["entry_point"] is None
    assert data["section_count"] == symbol_exporter.MAX_LISTED_SECTIONS + 3
    assert len(data["sections"]) == symbol_exporter.MAX_LISTED_SECTIONS and result["meta"]["truncated"] is True
    assert any("no publics" in warning for warning in result["warnings"])


def test_parse_map_rejects_text_that_is_not_a_map(reg, tmp_path):
    result = call(reg, MAP, path=write(tmp_path, "notes.txt", "just some notes\nnothing else\n"))
    assert code(result) == "unsupported_binary" and "not an MSVC- or IDA-style linker map" in result["error"]["message"]


@pytest.mark.parametrize("name, content", [
    ("empty.map", b""), ("zero.map", b"Start Length\x00\x01\x02 garbage"), ("pe.map", rsds_pe()),
    ("elf.map", build_elf_header()),
])
def test_parse_map_refuses_binary_data(reg, tmp_path, name, content):
    assert code(call(reg, MAP, path=write(tmp_path, name, content))) == "unsupported_binary"


def test_parse_map_reports_an_oversized_line(reg, tmp_path):
    text = MSVC_MAP + " " + "x" * 70000 + "\n"
    result = call(reg, MAP, path=write(tmp_path, "long.map", text))
    assert code(result) == "analysis_failed" and "cannot be parsed as a linker map" in result["error"]["message"]


# ---------------------------------------------------------------------------
# verify_script
# ---------------------------------------------------------------------------

GDB_SCRIPT = """\
# loader
set $sym_base = 0x140000000
add-symbol-file "symbols.elf" $sym_base+0x1000 -s .data $sym_base+0x4000
info symbol $sym_base+0x1040
"""


def test_verify_a_valid_gdb_script(reg):
    data = ok(call(reg, VERIFY, script=GDB_SCRIPT, dialect="gdb"))
    assert data["valid"] is True and data["problem"] is None and data["line"] is None
    assert data["commands"] == 3 and data["symbol_files"] == ["symbols.elf"]
    assert data["variables"] == [{"name": "$sym_base", "value": "0x140000000"}]
    assert data["sections"] == [{"name": ".data", "address": "0x140004000"}]
    assert data["addresses"]["items"] == ["0x140001000", "0x140001040"]


def test_verify_a_valid_lldb_script(reg):
    script = ('target modules add "symbols.elf"\n'
              'target modules load --file "symbols.elf" --slide 0x0\nimage lookup --address 0x140001000\n')
    data = ok(call(reg, VERIFY, script=script, dialect="lldb", limit=1))
    assert data["valid"] is True and data["commands"] == 3 and data["addresses"]["total"] == 2


def test_verify_reports_the_first_problem(reg):
    result = call(reg, VERIFY, script="# ok\nshell rm -rf /\n", dialect="gdb")
    data = ok(result)
    assert data["valid"] is False and data["line"] == 2 and "unsupported GDB command" in data["problem"]
    assert data["commands"] == 0 and data["addresses"]["total"] == 0
    lldb = ok(call(reg, VERIFY, script='target symbols add "`whoami`"\n', dialect="lldb"))
    assert lldb["valid"] is False and lldb["line"] == 1


def test_verify_a_problem_without_a_line(reg):
    data = ok(call(reg, VERIFY, script="\n" * symbol_exporter.MAX_SCRIPT_CHARS, dialect="gdb"))
    assert data["valid"] is False and data["line"] is None and "lines" in data["problem"]


def test_verify_an_empty_script(reg):
    result = call(reg, VERIFY, script="# nothing\n\n", dialect="lldb")
    assert ok(result)["valid"] is True and any("no commands" in warning for warning in result["warnings"])


def test_verify_caps_long_lists(reg):
    count = symbol_exporter.MAX_SCRIPT_ITEMS + 1
    lines = [f"set $v{index} = 0x{index:x}" for index in range(count)]
    lines += [f"add-symbol-file f{index} 0x1000" for index in range(count)]
    sections = " ".join(f"-s .s{index} 0x{index + 1:x}" for index in range(symbol_exporter.MAX_LISTED_SECTIONS + 1))
    lines.append(f"add-symbol-file last 0x1000 {sections}")
    result = call(reg, VERIFY, script="\n".join(lines) + "\n", dialect="gdb")
    data = ok(result)
    assert len(data["variables"]) == len(data["symbol_files"]) == symbol_exporter.MAX_SCRIPT_ITEMS
    assert len(data["sections"]) == symbol_exporter.MAX_LISTED_SECTIONS and result["meta"]["truncated"] is True


def test_verify_rejects_bad_arguments(reg):
    assert code(call(reg, VERIFY, script="x", dialect="windbg")) == "invalid_input"
    too_long = "#" * (symbol_exporter.MAX_SCRIPT_CHARS + 1)
    assert code(call(reg, VERIFY, script=too_long, dialect="gdb")) == "invalid_input"


# ---------------------------------------------------------------------------
# compute_export
# ---------------------------------------------------------------------------

def test_compute_export(reg):
    result = call(reg, EXPORT, analysis=ANALYSIS)
    data = ok(result)
    assert data["architecture"] == {"name": "x86_64", "machine": 62, "bits": 64, "endianness": "little",
                                    "flags": "0x0", "thumb_bit": False}
    assert data["image_base"] == data["origin"] == "0x140000000" and data["identity"] is None
    assert data["counts"]["functions"] == 4 and data["counts"]["objects"] == 2
    assert data["counts"]["aliases"] == 2  # helper_alias and the helper.cold.1 chunk label
    # 9 supplied (bad_ptr cannot be represented) + unsigned char and unsigned char[16] for g_table, whose
    # missing_t is not supplied (bn_adapter gives such variables a byte-array type)
    assert data["counts"]["types"] == 11
    skipped = {item["where"]: item for item in data["skipped"]["items"]}
    assert data["skipped"]["total"] == len(skipped) == 6
    assert skipped["$.analysis.functions[5]"]["reason"] == "below the lowest mapped address"
    assert "NUL" in skipped["$.analysis.functions[6]"]["reason"]
    assert set(skipped) >= {"$.analysis.functions[7]", "$.analysis.data_variables[2]",
                            "$.analysis.data_variables[3]", "$.analysis.types[9]"}
    assert [section["name"] for section in data["sections"]][:2] == [".text", ".data"]
    symbols = {item["name"]: item for item in data["symbols"]["items"]}
    assert symbols["main"]["section"] == ".text" and symbols["main"]["address"] == "0x140001000"
    assert symbols["main"]["parameters"][0] == {"name": "argc", "type": "int"} and symbols["main"]["variadic"]
    assert symbols["helper"]["ranges"] == [{"start": "0x140001040", "size": 32}, {"start": "0x140002000", "size": 16}]
    assert symbols["helper.cold.1"]["alias"] is True and symbols["helper_alias"]["type"] is None
    assert symbols["single_range"]["ranges"] == []
    assert symbols["g_counter"]["binding"] == "local" and symbols["g_counter"]["section"] == ".data"
    assert symbols["g_counter"]["type"] == "int" and symbols["g_table"]["type"] == "unsigned char[16]"
    elf = data["symbol_file"]
    assert elf["format"] == "elf" and elf["dwarf"] is True and elf["build_id"] is None and len(elf["sha256"]) == 64
    assert elf["verified"]["objects"] == 2 and elf["verified"]["dwarf_units"] == 1 and elf["verified"]["types"] > 0
    assert " demo\n" in data["linker_map"]["text"] and "entry point at        0001:00000000" in data["linker_map"]["text"]
    gdb, lldb = data["gdb_script"]["text"], data["lldb_script"]["text"]
    assert 'add-symbol-file "symbols.elf" $sym_base+0x1000' in gdb and "target modules add" in lldb
    assert any("supplied entries cannot be represented" in warning for warning in result["warnings"])
    assert any("'missing_t'" in warning for warning in result["warnings"])
    assert result["meta"]["analysis_source"] == "caller_supplied"


def test_enumerators_beyond_the_json_safe_range_are_text(reg):
    analysis = copy.deepcopy(ANALYSIS)
    flags = {"name": "enum flags", "size": 8, "encoding": "enum", "target": "int",
             "enumerators": [{"name": "ALL", "value": "0xffffffffffffffff"}, {"name": "LOW", "value": "-0x8000000000000000"},
                             {"name": "TEN", "value": "10"}]}
    analysis["types"].append(flags)
    data = ok(call(reg, EXPORT, analysis=analysis))
    assert data["counts"]["types"] == 12 and data["skipped"]["total"] == 6  # the enum is exported
    flags["enumerators"].append({"name": "HUGE", "value": "99999999999999999999"})  # beyond 2**64-1: the core says no
    data = ok(call(reg, EXPORT, analysis=analysis))
    assert "type cannot be represented" in {item["where"]: item for item in data["skipped"]["items"]}[
        f"$.analysis.types[{len(analysis['types']) - 1}]"]["reason"]
    assert symbol_exporter._enum_value(7) == 7 and symbol_exporter._enum_value("-12") == -12
    assert symbol_exporter._enum_value("0X1f") == 31
    result = call(reg, EXPORT, analysis=dict(analysis, types=[dict(flags, enumerators=[{"name": "A", "value": 1 << 60}])]))
    assert code(result) == "invalid_input" and "beyond +-(2**53-1)" in result["error"]["message"]


def test_compute_export_scripts_verify(reg):
    data = ok(call(reg, EXPORT, analysis=ANALYSIS, symbol_file="/tmp/demo.sym.elf", runtime_base="0x7ff600000000",
                   verify_limit=3))
    gdb = ok(call(reg, VERIFY, script=data["gdb_script"]["text"], dialect="gdb"))
    assert gdb["valid"] is True and gdb["symbol_files"] == ["/tmp/demo.sym.elf"]
    assert gdb["variables"] == [{"name": "$sym_base", "value": "0x7ff600000000"}]
    lldb = ok(call(reg, VERIFY, script=data["lldb_script"]["text"], dialect="lldb"))
    assert lldb["valid"] is True


def test_compute_export_without_dwarf(reg):
    data = ok(call(reg, EXPORT, analysis=ANALYSIS, include_dwarf=False))
    assert data["symbol_file"]["dwarf"] is False and data["counts"]["types"] == 0
    assert data["skipped"]["total"] == 5  # the type that cannot be represented is not even looked at


def test_compute_export_pages_and_clips(reg):
    functions = [{"address": 0x140001000 + index * 16, "name": f"function_with_a_long_name_{index:05d}", "size": 16}
                 for index in range(400)]
    analysis = {"arch": {"name": "x86_64"}, "image_base": "0x140000000", "functions": functions}
    result = call(reg, EXPORT, analysis=analysis, limit=10, verify_limit=0)
    data = ok(result)
    assert data["symbols"]["total"] == 400 and data["symbols"]["returned"] == 10
    assert data["linker_map"]["truncated"] is True and len(data["linker_map"]["text"]) <= 16384
    assert data["linker_map"]["text"].endswith("\n") and data["linker_map"]["size"] > 16384
    assert data["sections"][0]["synthetic"] is True and result["meta"]["truncated"] is True


def test_compute_export_caps_sections(reg):
    count = symbol_exporter.MAX_LISTED_SECTIONS + 5
    sections = [{"name": f".s{index}", "start": 0x140001000 + index * 16, "end": 0x140001008 + index * 16,
                 "kind": "rodata"} for index in range(count)]
    analysis = {"arch": {"name": "x86_64"}, "image_base": "0x140000000", "sections": sections,
                "functions": [{"address": "0x140001000", "name": "f"}]}
    result = call(reg, EXPORT, analysis=analysis)
    data = ok(result)
    assert data["counts"]["sections"] >= count and len(data["sections"]) == symbol_exporter.MAX_LISTED_SECTIONS
    assert result["meta"]["truncated"] is True


def test_compute_export_for_thumb(reg):
    analysis = {
        "arch": {"name": "thumb2"},
        "image_base": "0x8000",
        "entry_point": "0x10",  # below the origin: no entry in the map
        "sections": [{"name": ".text", "start": "0x8000", "end": "0x9000", "kind": "code"}],
        "functions": [{"address": "0x8000", "name": "reset", "size": 8, "thumb": True},
                      {"address": "0x8101", "name": "odd", "size": 4}],
        "data_variables": [{"address": "0x8004", "name": "literal", "size": 4}],
    }
    data = ok(call(reg, EXPORT, analysis=analysis))
    assert data["architecture"]["thumb_bit"] is True and data["architecture"]["bits"] == 32
    names = {item["name"] for item in data["symbols"]["items"]}
    assert {"$t", "$d"} <= names and "odd" not in names
    assert data["skipped"]["items"][0]["reason"] == "odd address for an ARM function"
    assert "entry point" not in data["linker_map"]["text"]


def test_compute_export_for_an_unknown_architecture(reg):
    base = {"image_base": 0, "functions": [{"address": 16, "name": "f", "size": 4}]}
    result = call(reg, EXPORT, analysis=dict(base, arch={"name": "weirdcpu"}))
    assert code(result) == "invalid_input" and "address_size" in result["error"]["message"]
    data = ok(call(reg, EXPORT, analysis=dict(base, arch={"name": "weirdcpu", "address_size": 4,
                                                          "endianness": "big"})))
    assert data["architecture"]["machine"] == 0 and data["architecture"]["endianness"] == "big"


def test_compute_export_identity_from_an_elf(reg, tmp_path):
    path = write(tmp_path, "orig.elf", symbol_elf(build_id=bytes(range(20))))
    analysis = dict(ANALYSIS, image_base="0x400000", sections=[],
                    functions=[{"address": "0x401000", "name": "main", "size": 16}], data_variables=[], types=[])
    data = ok(call(reg, EXPORT, analysis=analysis, path=path))
    assert data["identity"]["format"] == "elf" and data["symbol_file"]["build_id"] == bytes(range(20)).hex()
    assert "debug-file-directory" in data["gdb_script"]["text"]
    assert "target symbols add" in data["lldb_script"]["text"]


def test_compute_export_identity_from_a_pe(reg, tmp_path):
    data = ok(call(reg, EXPORT, analysis=ANALYSIS, path=write(tmp_path, "orig.exe", rsds_pe())))
    assert data["identity"] == {"format": "pe", "uuid": "3A948121-747C-B385-E78F-A83B9DAE2A69-00000001"}
    assert data["symbol_file"]["build_id"] == GUID.hex() + "00000001"
    assert "--slide" in data["lldb_script"]["text"]


@pytest.mark.parametrize("name, content, fragment", [
    ("notes.txt", b"not a binary\n", "is not an ELF, PE or Mach-O file"),
    ("cut.exe", rsds_pe()[:0x210], "cannot be read"),
])
def test_compute_export_identity_problems_are_warnings(reg, tmp_path, name, content, fragment):
    result = call(reg, EXPORT, analysis=ANALYSIS, path=write(tmp_path, name, content))
    assert ok(result)["identity"] is None and ok(result)["symbol_file"]["build_id"] is None
    assert any(fragment in warning for warning in result["warnings"])


@pytest.mark.parametrize("changes, fragment", [
    ({"functions": [{"address": "0x10", "name": "low"}], "data_variables": []}, "nothing to export"),
    ({"sections": [{"name": ".text", "start": "0x140002000", "end": "0x140001000", "kind": "code"}]},
     "ends at or before its start"),
    ({"types": [{"name": "int", "size": 4, "encoding": "signed"}, {"name": "int", "size": 8, "encoding": "signed"}]},
     "conflicting definitions"),
    ({"arch": {"name": "x86"}}, "cannot be exported"),
])
def test_compute_export_rejects_inconsistent_analysis(reg, changes, fragment):
    result = call(reg, EXPORT, analysis=dict(ANALYSIS, **changes))
    assert code(result) == "invalid_input" and fragment in result["error"]["message"]


def test_compute_export_keeps_the_first_skip_details(reg):
    functions = [{"address": index, "name": f"low_{index}"} for index in range(symbol_exporter.MAX_SKIP_DETAILS + 7)]
    analysis = dict(ANALYSIS, functions=functions + ANALYSIS["functions"][:1], data_variables=[], types=[])
    data = ok(call(reg, EXPORT, analysis=analysis))
    assert data["skipped"]["total"] == symbol_exporter.MAX_SKIP_DETAILS + 7
    assert len(data["skipped"]["items"]) == symbol_exporter.MAX_SKIP_DETAILS


def test_compute_export_rejects_a_runtime_base_below_the_origin(reg):
    analysis = dict(ANALYSIS, sections=[{"name": ".low", "start": "0x13ff00000", "end": "0x13ff01000",
                                         "kind": "rodata"}] + ANALYSIS["sections"])
    result = call(reg, EXPORT, analysis=analysis, runtime_base="0x1000")
    assert code(result) == "invalid_input" and "too low" in result["error"]["message"]


def test_compute_export_schema_errors(reg):
    result = call(reg, EXPORT, analysis={"arch": {"name": "x86_64"}, "image_base": "0x1000", "extra": 1})
    assert code(result) == "invalid_input" and "$.analysis" in result["error"]["message"]
    assert code(call(reg, EXPORT, analysis={"image_base": 0})) == "invalid_input"


def _single(**changes):
    analysis = {"arch": {"name": "x86_64"}, "image_base": "0x400000",
                "functions": [{"address": "0x401000", "name": "f", "size": 16}]}
    analysis.update(changes)
    return analysis


def test_compute_export_module_name_is_a_path_or_a_name(reg):
    """bn_adapter.collect: the file name (not the path) names the CU and the map; an absolute directory is comp_dir."""
    by_name = ok(call(reg, EXPORT, analysis=_single(module_name="demo.exe")))
    for path in ("C:\\work\\demo.exe.bndb", "/work/demo.exe"):
        data = ok(call(reg, EXPORT, analysis=_single(module_name=path)))
        assert data["linker_map"]["text"].startswith(" demo\n")
        assert data["symbol_file"]["sha256"] != by_name["symbol_file"]["sha256"]  # DW_AT_comp_dir added
    relative = ok(call(reg, EXPORT, analysis=_single(module_name="work/demo.exe")))
    assert relative["symbol_file"]["sha256"] == by_name["symbol_file"]["sha256"]  # no comp_dir for a relative path
    for odd in ("\u0000", "   ", "dir/", "x.bndb\\"):  # sanitised or defaulted, never rejected
        data = ok(call(reg, EXPORT, analysis=_single(module_name=odd)))
        assert data["symbol_file"]["verified"]["dwarf_units"] == 1
    assert ok(call(reg, EXPORT, analysis=_single(module_name="dir/")))["linker_map"]["text"].startswith(" symbols\n")


def test_compute_export_thumb_follows_the_architecture(reg):
    x86 = ok(call(reg, EXPORT, analysis=_single(functions=[{"address": "0x401000", "name": "f", "size": 4,
                                                           "thumb": True}])))
    assert x86["symbols"]["items"][0]["thumb"] is False  # no Thumb bit on x86_64
    analysis = _single(arch={"name": "thumb2"}, image_base="0x8000",
                       functions=[{"address": "0x8000", "name": "t", "size": 4},
                                  {"address": "0x8010", "name": "a", "size": 4, "thumb": False}])
    names = {item["name"]: item for item in ok(call(reg, EXPORT, analysis=analysis))["symbols"]["items"]}
    assert names["t"]["thumb"] is True and names["a"]["thumb"] is False


def test_compute_export_function_ranges_as_bn_adapter(reg):
    split = [{"start": "0x401000", "end": "0x401020"}, {"start": "0x401020", "end": "0x401030"},
             {"start": "0x402000", "end": "0x402010"}]
    data = ok(call(reg, EXPORT, analysis=_single(functions=[{"address": "0x401000", "name": "f", "ranges": split}])))
    f = next(item for item in data["symbols"]["items"] if item["name"] == "f")
    assert f["size"] == 0x30 and f["ranges"] == [{"start": "0x401000", "size": 0x30}, {"start": "0x402000", "size": 16}]
    below = split + [{"start": "0x100", "end": "0x110"}]  # one range below the origin: no ranges at all
    data = ok(call(reg, EXPORT, analysis=_single(functions=[{"address": "0x401000", "name": "f", "ranges": below}])))
    f = next(item for item in data["symbols"]["items"] if item["name"] == "f")
    assert f["ranges"] == [] and f["size"] == 0x30
    elsewhere = [{"start": "0x403000", "end": "0x403010"}, {"start": "0x404000", "end": "0x404010"}]
    data = ok(call(reg, EXPORT, analysis=_single(functions=[{"address": "0x401000", "name": "f", "ranges": elsewhere}])))
    assert data["symbols"]["items"][0]["ranges"] == [] and data["symbols"]["items"][0]["size"] == 0


def test_compute_export_data_types_as_bn_adapter(reg):
    types = [{"name": "int", "size": 4, "encoding": "signed"},
             {"name": "myint", "size": 0, "encoding": "typedef", "target": "int"},
             {"name": "unsigned char[8]", "size": 8, "encoding": "array", "target": "int", "count": 2},
             {"name": "struct big", "size": 1 << 52, "encoding": "struct"},
             {"name": "to_missing", "size": 0, "encoding": "typedef", "target": "missing"},
             {"name": "to_void", "size": 0, "encoding": "const"},
             {"name": "loop_a", "size": 0, "encoding": "typedef", "target": "loop_b"},
             {"name": "loop_b", "size": 0, "encoding": "typedef", "target": "loop_a"}]
    variables = [{"address": "0x403000", "name": "sized_by_type", "type": "myint"},
                 {"address": "0x403010", "name": "untyped", "size": 8},
                 {"address": "0x403020", "name": "untyped_empty"},
                 {"address": "0x403030", "name": "huge", "size": 1 << 50},
                 {"address": "0xfff8000000000000", "name": "too_big", "type": "struct big"},
                 {"address": "0x403040", "name": "v_missing", "type": "to_missing"},
                 {"address": "0x403050", "name": "v_void", "type": "to_void"},
                 {"address": "0x403060", "name": "v_loop", "type": "loop_a"}]
    data = ok(call(reg, EXPORT, analysis=_single(data_variables=variables, types=types)))
    names = {item["name"]: item for item in data["symbols"]["items"]}
    assert names["sized_by_type"]["size"] == 4 and names["sized_by_type"]["type"] == "myint"
    assert names["untyped"]["type"] == "unsigned char[8]"  # the supplied definition is reused
    assert names["untyped_empty"]["type"] is None and names["untyped_empty"]["size"] == 0
    assert names["huge"]["type"] == "unsigned char[1125899906842624]"
    assert names["too_big"]["size"] == 0 and names["too_big"]["type"] == "struct big"  # would pass 2**64: unsized
    for name in ("v_missing", "v_void", "v_loop"):  # no size to be found through the typedef chain
        assert names[name]["size"] == 0
    assert data["counts"]["types"] == 10  # 8 supplied + unsigned char and unsigned char[1125899906842624]
    plain = ok(call(reg, EXPORT, analysis=_single(data_variables=variables, types=types), include_dwarf=False))
    assert {item["name"]: item for item in plain["symbols"]["items"]}["untyped"]["type"] is None


def test_raw_tools_enforce_the_file_size_limit(plugin_registry, tmp_path):
    registry = plugin_registry(PLUGIN, max_file_bytes=64)
    path = write(tmp_path, "big.elf", symbol_elf())
    for name in (IDENTIFY, LIST, MAP):
        assert code(call(registry, name, path=path)) == "limit_exceeded"
    assert code(call(registry, EXPORT, analysis=ANALYSIS, path=path)) == "limit_exceeded"


def _mutations(data: bytes, count: int, seed: int):
    import random
    rng = random.Random(seed)
    for _ in range(count):
        mutated = bytearray(data)
        for _ in range(rng.randrange(1, 24)):
            mutated[rng.randrange(len(mutated))] = rng.randrange(256)
        yield bytes(mutated)
    for cut in range(0, len(data), max(1, len(data) // 24)):
        yield data[:cut]


def test_hostile_files_always_give_an_envelope(reg, tmp_path):
    """Truncated, mutated, random and wrong-format files: a well-formed result, never an internal error."""
    import random
    rng = random.Random(7)
    blobs = list(_mutations(symbol_elf(build_id=bytes(20)), 40, 1)) + list(_mutations(rsds_pe(), 30, 2))
    blobs += list(_mutations(macho(), 15, 3)) + list(_mutations(MSVC_MAP.encode(), 15, 4))
    blobs += [bytes(rng.randrange(256) for _ in range(512)), b"\x7fELF", b"MZ", b"PK\x03\x04" + bytes(60)]
    paths = [write(tmp_path, f"h{index}.bin", blob) for index, blob in enumerate(blobs)]
    paths += [str(tmp_path), str(tmp_path / "missing.bin")]
    for path in paths:
        for name in (IDENTIFY, LIST, MAP):
            result = call(reg, name, path=path)
            assert set(result) >= {"ok", "data", "error", "meta"}
            assert result["ok"] or result["error"]["code"] != "internal_error", (name, path, result["error"])
        result = call(reg, EXPORT, analysis=ANALYSIS, path=path)
        assert result["ok"] or result["error"]["code"] != "internal_error", (path, result["error"])


@pytest.mark.parametrize("arguments", [
    {}, {"path": 1}, {"path": ""}, {"path": "relative.bin"}, {"path": "C:/x", "extra": True},
])
def test_raw_tools_reject_bad_arguments(reg, arguments):
    for name in (IDENTIFY, LIST, MAP):
        assert code(call(reg, name, **arguments)) in ("invalid_input", "invalid_path", "access_denied", "file_not_found")


def test_compute_export_read_back_failure_is_internal(reg, monkeypatch):
    real = plugins.import_core
    errors = real(PLUGIN, "symbol_exporter", "errors")

    class BrokenReader:
        @staticmethod
        def read_symbol_file(data, base):
            raise errors.ParseError("bad magic", 0)

    monkeypatch.setattr(plugins, "import_core", lambda plugin_id, pkg, module="": (
        BrokenReader if module == "symbol_reader" else real(plugin_id, pkg, module)))
    result = call(reg, EXPORT, analysis=ANALYSIS)
    assert code(result) == "internal_error" and "does not read back" in result["error"]["message"]


# ---------------------------------------------------------------------------
# real system binaries (opt-in: BN_ORCH_REAL_BINARIES=1)
# ---------------------------------------------------------------------------

def _real(plugin_registry, name):
    found = [path for path in system_binaries() if os.path.basename(path).lower() == name]
    if not found:
        pytest.skip(f"{name} is not present on this machine")
    path = found[0]
    return plugin_registry(PLUGIN, allowed_roots=(os.path.dirname(path),)), path


@requires_real_binaries
def test_real_notepad(plugin_registry):
    registry, path = _real(plugin_registry, "notepad.exe")
    data = ok(call(registry, IDENTIFY, path=path))
    assert data["format"] == "pe" and data["elf"] is None
    if data["matchable"]:  # Windows binaries carry a CodeView record
        assert len(data["codeview"]["symbol_server_key"]) >= 33 and data["gdb_build_id"]
    assert code(call(registry, LIST, path=path)) == "unsupported_binary"  # PE, not ELF
    assert code(call(registry, MAP, path=path)) == "unsupported_binary"  # binary, not a text map
    export = ok(call(registry, EXPORT, analysis=ANALYSIS, path=path))
    assert export["identity"]["format"] == "pe" and export["symbol_file"]["verified"]["dwarf_units"] == 1


def _codeview_record(path):
    """The (GUID text, age) of a PE file's first CodeView RSDS record, parsed independently of the core."""
    import uuid
    with open(path, "rb") as handle:
        data = handle.read()
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    sections, optional_size = struct.unpack_from("<H", data, pe + 6)[0], struct.unpack_from("<H", data, pe + 20)[0]
    optional = pe + 24
    directories = optional + (96 if struct.unpack_from("<H", data, optional)[0] == 0x10B else 112)
    rva, size = struct.unpack_from("<II", data, directories + 6 * 8)
    for index in range(sections):
        virtual_size, address, raw_size, raw = struct.unpack_from("<IIII", data, optional + optional_size + index * 40 + 8)
        if address <= rva < address + max(virtual_size, raw_size):
            offset = raw + rva - address
            break
    else:
        return None
    for index in range(size // 28):
        kind, _, _, pointer = struct.unpack_from("<IIII", data, offset + index * 28 + 12)
        if kind == 2 and data[pointer:pointer + 4] == b"RSDS":
            guid = str(uuid.UUID(bytes_le=data[pointer + 4:pointer + 20])).upper()
            return guid, struct.unpack_from("<I", data, pointer + 20)[0]
    return None


@requires_real_binaries
@pytest.mark.parametrize("name", ["notepad.exe", "cmd.exe"])
def test_real_codeview_matches_an_independent_parse(plugin_registry, name):
    found = [os.path.join(os.path.dirname(path), name) for path in system_binaries()]
    found = [path for path in found if os.path.isfile(path)]
    if not found:
        pytest.skip(f"{name} is not present on this machine")
    registry = plugin_registry(PLUGIN, allowed_roots=(os.path.dirname(found[0]),))
    data = ok(call(registry, IDENTIFY, path=found[0]))
    expected = _codeview_record(found[0])
    assert data["format"] == "pe" and data["matchable"] is (expected is not None)
    if expected is not None:
        guid, age = expected
        assert data["codeview"] == {"guid": guid, "age": age, "symbol_server_key": guid.replace("-", "") + f"{age:X}"}
        assert data["gdb_build_id"] == guid.replace("-", "").lower()
    assert code(call(registry, LIST, path=found[0])) == "unsupported_binary"
    assert code(call(registry, MAP, path=found[0])) == "unsupported_binary"


@requires_real_binaries
def test_real_kernel32_identity(plugin_registry):
    registry, path = _real(plugin_registry, "kernel32.dll")
    assert ok(call(registry, IDENTIFY, path=path))["format"] == "pe"
