"""exception-flow adapter tests (need an exception-flow checkout: see conftest.PLUGIN_ROOTS).

Every input is built here, in memory: PE images are rebuilt around byte chunks copied from real MSVC
output (the known-answer vectors of the plugin's own tests: an x64 ``__CxxFrameHandler4`` image, an
x64 ``__CxxFrameHandler3`` image and an x86 ``_except_handler4`` + ``__CxxFrameHandler3`` image, all of
the same small test program), and ARM64, MinGW and ELF files are assembled with the plugin core's own
builders.  Tests that read system binaries are gated behind BN_ORCH_REAL_BINARIES (CI never sets it).
"""

from __future__ import annotations

import json
import os
import struct

import pytest
from conftest import TINY_PE
from realbin import requires_real_binaries

from bn_orchestrator import plugins
from bn_orchestrator.adapters import exception_flow as adapter
from bn_orchestrator.adapters.base import BN_ANALYSIS, RAW_BYTES, StrictValidator, ToolSpec
from bn_orchestrator.manifest import validate_fragment

B = 0x140000000
TEXT = 0x60000020  # CODE | EXECUTE | READ
RDATA = 0x40000040  # INITIALIZED_DATA | READ
RWDATA = 0xC0000040  # INITIALIZED_DATA | READ | WRITE

# --- MSVC 14.51 output (cl /O1 /EHsc /GS), copied from the plugin's tests/ef_vectors.py -----------------
FH4_KAT_SEH, FH4_KAT_CXX = 0x122C, 0x1150
FH4_C_SPECIFIC_HANDLER, FH4_CXX_FRAME_HANDLER4 = 0x1FB0, 0x2F90
FH4_CHUNKS = [
    (0x22018, "1909010009620000b01f0000030000003d12000043120000fe840100000000003d1200004b120000"
              "118501004b12000059120000631200000100000063120000"),  # UNWIND_INFO + scope table of kat_seh
    (0x22060, "190f04000f340f000f920b70902f000074200200"),  # UNWIND_INFO of kat_cxx
    (0x22074, "388120020090200200b7200200"),  # FuncInfo4
    (0x22081, "080ab8100000d0300ab8100000e068"),  # UWMap4
    (0x22090, "0202040698200200"),  # TryBlockMap4
    (0x22098, "061712c84a020050c6840100ee16f04a020048a8840100be1180a8840100b0"),  # HandlerMap4
    (0x220B7, "04cd02063600"),  # IPtoStateMap4
    (0x24AC8, "789301400100000000000000000000002e3f415672756e74696d655f6572726f7240737464404000"),
    (0x24AF0, "789301400100000000000000000000002e4800"),
    (0x26030, "501100001f12000060200200"),  # RUNTIME_FUNCTION kat_cxx
    (0x2603C, "2c1200007312000018200200"),  # RUNTIME_FUNCTION kat_seh
]  # fmt: skip
FH4_SECTIONS = [(".text", 0x1000, 0x17BA0, TEXT), (".rdata", 0x19000, 0xAFF8, RDATA), (".data", 0x24000, 0x1648, RWDATA),
                (".pdata", 0x26000, 0x15CC, RDATA)]  # fmt: skip

FH3_C_SPECIFIC_HANDLER, FH3_CXX_FRAME_HANDLER3 = 0x1FC0, 0x2850
FH3_CHUNKS = [
    (0x17310, "2205931904000000d4ff010001000000f4ff01000300000048000200280000000000000001000000"),  # FuncInfo
    (0x1FF78, "1909010009620000c01f000003000000451200004b120000a35d0100000000004512000053120000"
              "b65d010053120000611200006b120000010000006b120000"),  # UNWIND_INFO + scope table of kat_seh
    (0x1FFC0, "1917040017340f000b9207705028000010730100"),  # UNWIND_INFO of kat_cxx
    (0x1FFD4, "ffffffff8b5d0100000000000000000001000000975d01000000000000000000"),  # UnwindMap
    (0x1FFF4, "0100000002000000030000000300000008000200"),  # TryBlockMap
    (0x20008, "09000000c82a020030000000205d01003800000000000000f02a020024000000555d010038000000"
              "400000000000000000000000705d010038000000"),  # HandlerType[3]
    (0x20048, "0b1200000200000026120000ffffffff345d010003000000"),  # IPtoStateMap
    (0x22AC8, "a07301400100000000000000000000002e3f415672756e74696d655f6572726f7240737464404000"),
    (0x22AF0, "a07301400100000000000000000000002e4800"),
    (0x24030, "5011000027120000c0ff0100"),  # RUNTIME_FUNCTION kat_cxx
    (0x2403C, "341200007b12000078ff0100"),  # RUNTIME_FUNCTION kat_seh
]  # fmt: skip
FH3_SECTIONS = [(".text", 0x1000, 0x15270, TEXT), (".rdata", 0x17000, 0xAC80, RDATA), (".data", 0x22000, 0x1648, RWDATA),
                (".pdata", 0x24000, 0x13C8, RDATA)]  # fmt: skip

X86_BASE = 0x400000
X86_KAT_SEH, X86_KAT_CXX = 0x4011FD, 0x401122
X86_SEH_PROLOG4, X86_CXX_FRAME_HANDLER3, X86_EXCEPT_HANDLER4 = 0x1380, 0x2570, 0x25F0
X86_SCOPE_TABLE, X86_FUNCINFO = 0x41B098, 0x41B100
X86_CHUNKS = [
    (0x1122, "6a24b8a54a4100e812020000"),  # kat_cxx: push 24h; mov eax, offset __ehhandler$_kat_cxx; call
    (0x11FD, "6a0c6898b04100e877010000"),  # kat_seh: push 0Ch; push offset table; call __SEH_prolog4
    (0x14AA5, "90908b5424088d420c8b4acc33c8e818c8feffb800b14100e9aedafeff"),  # __ehhandler$_kat_cxx
    (0x1B098, "feffffff00000000d4ffffff00000000feffffff341240004212400000000000000000002a124000"
              "feffffff6112400065124000"),  # EH4 scope table of kat_seh
    (0x1B0CC, "0100000002000000030000000300000024b14100"),  # TryBlockMap
    (0x1B0E0, "ffffffff904a4100000000000000000001000000984a41000000000000000000"),  # UnwindMap
    (0x1B100, "2205931904000000e0b0410001000000ccb0410000000000000000000000000001000000"),  # FuncInfo
    (0x1B124, "090000000cc94100e0ffffff63114000000000002cc94100dcffffff83114000400000000000000000000000"
              "8e114000"),  # HandlerType[3]
    (0x1C90C, "b8514100000000002e3f415672756e74696d655f6572726f7240737464404000"),
    (0x1C92C, "b8514100000000002e4800"),
    # the start of __SEH_prolog4 (push offset _except_handler4; push fs:[0]), so the helper is found by its code
    (0x1380, "68f025400064ff3500000000"),
]  # fmt: skip
X86_SECTIONS = [(".text", 0x1000, 0x13BCF, TEXT), (".rdata", 0x15000, 0x6DF0, RDATA), (".data", 0x1C000, 0xFDC, RWDATA)]


# ---------------------------------------------------------------------------
# synthetic file builders
# ---------------------------------------------------------------------------


def sparse(chunks, size=0):
    end = max([rva + len(bytes.fromhex(blob)) for rva, blob in chunks] + [size])
    image = bytearray(end)
    for rva, blob in chunks:
        raw = bytes.fromhex(blob)
        image[rva : rva + len(raw)] = raw
    return image


def pe_file(image, sections, *, machine=0x8664, base=B, pe32_plus=True, directories=None):
    """A PE file whose sections hold ``image[rva:rva+size]`` (trailing zeros trimmed from the raw data)."""
    optional = bytearray(240 if pe32_plus else 224)
    optional[0:2] = struct.pack("<H", 0x20B if pe32_plus else 0x10B)
    if pe32_plus:
        struct.pack_into("<Q", optional, 24, base)
    else:
        struct.pack_into("<I", optional, 28, base)
    end = max(rva + size for _, rva, size, _ in sections)
    struct.pack_into("<IIII", optional, 32, 0x1000, 0x200, 0, 0)
    struct.pack_into("<II", optional, 56, (end + 0xFFF) & ~0xFFF, 0x400)
    count_at = 108 if pe32_plus else 92
    struct.pack_into("<I", optional, count_at, 16)
    for index, (rva, size) in (directories or {}).items():
        struct.pack_into("<II", optional, count_at + 4 + 8 * index, rva, size)
    table = b""
    raw = b""
    strings = b""
    offset = 0x400
    for name, rva, size, characteristics in sections:
        body = bytes(image[rva : rva + size]).rstrip(b"\x00")
        body += bytes(-len(body) % 0x200)
        if len(name) > 8:  # a long name lives in the COFF string table, as MinGW writes ".eh_frame"
            label = f"/{4 + len(strings)}".encode()
            strings += name.encode() + b"\0"
        else:
            label = name.encode()
        table += struct.pack("<8sIIIIIIHHI", label, size, rva, len(body), offset if body else 0, 0, 0, 0, 0,
                             characteristics)  # fmt: skip
        raw += body
        offset += len(body)
    coff = struct.pack("<HHIIIHH", machine, len(sections), 0, offset if strings else 0, 0, len(optional), 0x22)
    headers = bytearray(0x400)
    head = b"MZ" + bytes(0x3A) + struct.pack("<I", 0x40) + b"PE\0\0" + coff + bytes(optional) + table
    headers[: len(head)] = head
    tail = struct.pack("<I", 4 + len(strings)) + strings if strings else b""
    return bytes(headers) + raw + tail


def put_imports(image, rva, dll, names, *, pe32_plus=True, ordinals=()):
    """An import directory at ``rva``; returns ``{name: IAT slot RVA}``."""
    size = 8 if pe32_plus else 4
    entries = len(names) + len(ordinals) + 1
    lookup = rva + 40
    iat = lookup + entries * size
    position = iat + entries * size
    dll_rva = position
    image[position : position + len(dll) + 1] = dll.encode() + b"\0"
    position += len(dll) + 2
    values = []
    for name in names:
        values.append(position)
        blob = b"\0\0" + name.encode() + b"\0"
        image[position : position + len(blob)] = blob
        position += len(blob) + (len(blob) & 1)
    values += [(1 << (8 * size - 1)) | ordinal for ordinal in ordinals]
    fmt = "<Q" if pe32_plus else "<I"
    for index, value in enumerate(values):
        image[lookup + index * size : lookup + (index + 1) * size] = struct.pack(fmt, value)
        image[iat + index * size : iat + (index + 1) * size] = struct.pack(fmt, value)
    image[rva : rva + 20] = struct.pack("<IIIII", lookup, 0, 0, dll_rva, iat)
    return {name: iat + index * size for index, name in enumerate(names)}


def put_exports(image, rva, functions, forwarded=()):
    """An export directory at ``rva`` naming ``{name: function RVA}``; returns ``(rva, size)``."""
    names = sorted(functions) + sorted(forwarded)
    count = len(names)
    table = rva + 40
    name_table = table + 4 * count
    ordinal_table = name_table + 4 * count
    position = ordinal_table + 2 * count
    name_rvas = []
    for name in names:
        name_rvas.append(position)
        image[position : position + len(name) + 1] = name.encode() + b"\0"
        position += len(name) + 1
    forwarder = position
    image[forwarder : forwarder + 12] = b"OTHER.thing\0"
    position += 12
    for index, name in enumerate(names):
        target = functions.get(name, forwarder)
        struct.pack_into("<I", image, table + 4 * index, target)
        struct.pack_into("<I", image, name_table + 4 * index, name_rvas[index])
        struct.pack_into("<H", image, ordinal_table + 2 * index, index)
    image[rva : rva + 40] = struct.pack("<IIHHIIIIIII", 0, 0, 0, 0, 0, 1, count, count, table, name_table, ordinal_table)
    return rva, position - rva


def thunk(image, at, slot):
    image[at : at + 6] = b"\xff\x25" + struct.pack("<i", slot - (at + 6))


def fh4_image(names="imports"):
    image = sparse(FH4_CHUNKS, 0x27000)
    directories = {3: (0x26030, 0x18)}
    if names == "imports":
        slots = put_imports(image, 0x1A000, "VCRUNTIME140.dll", ["memset", "__C_specific_handler", "__CxxFrameHandler4"],
                            ordinals=(7,))  # fmt: skip
        directories[1] = (0x1A000, 40)
        thunk(image, FH4_C_SPECIFIC_HANDLER, slots["__C_specific_handler"])
        thunk(image, FH4_CXX_FRAME_HANDLER4, slots["__CxxFrameHandler4"])
    return image, directories


def fh4_pe(names="imports", directories=None):
    image, found = fh4_image(names)
    return pe_file(image, FH4_SECTIONS, directories=found if directories is None else directories)


def fh3_pe():
    image = sparse(FH3_CHUNKS, 0x25000)
    exports = put_exports(image, 0x18000, {"__C_specific_handler": FH3_C_SPECIFIC_HANDLER,
                                           "__CxxFrameHandler3": FH3_CXX_FRAME_HANDLER3}, forwarded=("Forwarded",))
    return pe_file(image, FH3_SECTIONS, directories={0: exports, 3: (0x24030, 0x18)})


def x86_pe(*, safeseh=True):
    image = sparse(X86_CHUNKS, 0x1D000)
    slots = put_imports(image, 0x16000, "VCRUNTIME140.dll", ["__CxxFrameHandler3"], pe32_plus=False)
    image[X86_CXX_FRAME_HANDLER3 : X86_CXX_FRAME_HANDLER3 + 6] = b"\xff\x25" + struct.pack(
        "<I", X86_BASE + slots["__CxxFrameHandler3"]
    )  # jmp [__imp____CxxFrameHandler3]: an import thunk
    directories = {1: (0x16000, 40)}
    if safeseh:
        struct.pack_into("<I", image, 0x16800, 0x48)  # IMAGE_LOAD_CONFIG_DIRECTORY32.Size
        struct.pack_into("<II", image, 0x16840, X86_BASE + 0x16900, 1)  # SEHandlerTable, SEHandlerCount
        struct.pack_into("<I", image, 0x16900, X86_EXCEPT_HANDLER4)
        directories[10] = (0x16800, 0x48)
    return pe_file(image, X86_SECTIONS, machine=0x14C, base=X86_BASE, pe32_plus=False, directories=directories)


class Harness:
    def __init__(self, registry, tmp_path):
        self.registry = registry
        self.tmp_path = tmp_path

    def core(self, name):
        return plugins.import_core(adapter.PLUGIN_ID, adapter.PACKAGE, name)

    def file(self, name, data):
        path = self.tmp_path / name
        path.write_bytes(data)
        return str(path)

    def call(self, tool, **arguments):
        return self.registry.dispatch(f"exception-flow.{tool}", arguments)

    def ok(self, tool, **arguments):
        result = self.call(tool, **arguments)
        assert result["ok"] is True, result["error"]
        return result


@pytest.fixture
def ef(plugin_registry, tmp_path):
    return Harness(plugin_registry("exception-flow"), tmp_path)


def spans(data):
    return [(item["source"], int(item["start"], 16), int(item["end"], 16)) for item in data["regions"]["items"]]


# ---------------------------------------------------------------------------
# specs and manifest
# ---------------------------------------------------------------------------


def test_tool_specs_are_valid_and_match_the_manifest():
    names = {spec.name: spec for spec in adapter.TOOLS}
    assert set(names) == {"exception-flow.scan", "exception-flow.list_runtime_functions",
                          "exception-flow.parse_unwind_info", "exception-flow.find_state_ranges"}  # fmt: skip
    for spec in adapter.TOOLS:
        assert isinstance(spec, ToolSpec) and len(spec.name) <= 40
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) == set(spec.data_schema["properties"])
    assert names["exception-flow.find_state_ranges"].requirement == BN_ANALYSIS
    assert all(names[name].requirement == RAW_BYTES for name in names if not name.endswith("find_state_ranges"))
    path = os.path.join(os.path.dirname(adapter.__file__), "..", "manifest", "exception-flow.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    fragment = validate_fragment(json.loads(raw.decode("utf-8")), "exception-flow.json")
    assert {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]} == {
        (spec.name, spec.requirement, spec.bn_sources) for spec in adapter.TOOLS
    }


def test_missing_plugin_still_lists_the_tools(registry, tiny_pe):
    for tool in ("scan", "list_runtime_functions"):
        assert registry.dispatch(f"exception-flow.{tool}", {"path": tiny_pe})["error"]["code"] == "plugin_unavailable"
    result = registry.dispatch("exception-flow.parse_unwind_info", {"path": tiny_pe, "address": "0x140001000"})
    assert result["error"]["code"] == "plugin_unavailable"
    analysis = {"function": "0x1000", "blocks": [{"start": "0x1000", "end": "0x1001", "successors": [],
                                                  "instructions": ["0x1000"], "bytes_hex": "c3"}]}  # fmt: skip
    result = registry.dispatch("exception-flow.find_state_ranges", {"analysis": analysis})
    assert result["error"]["code"] == "plugin_unavailable"


# ---------------------------------------------------------------------------
# scan: PE x64 (FH4 via import thunks, FH3 via exports, unnamed via structure)
# ---------------------------------------------------------------------------


def test_scan_fh4_through_import_thunks(ef):
    result = ef.ok("scan", path=ef.file("fh4.exe", fh4_pe()))
    data = result["data"]
    assert data["format"] == {"container": "pe", "machine": "x86_64", "address_size": 8, "big_endian": False,
                              "image_base": "0x140000000"}  # fmt: skip
    assert data["collectors"] == ["pe_unwind_data"]
    assert spans(data) == [
        ("msvc_fh4", B + 0x1203, B + 0x121E),
        ("x64_seh", B + 0x123D, B + 0x1243),
        ("x64_seh", B + 0x123D, B + 0x124B),
        ("x64_seh", B + 0x1259, B + 0x1263),
    ]
    cxx = data["regions"]["items"][0]
    assert cxx["function"] == hex(B + FH4_KAT_CXX) and cxx["state"] == 1 and cxx["state_label"] == "state 1"
    assert [(h["kind"], h["type_name"], h["object_offset"], h["continuations"]) for h in cxx["handlers"]] == [
        ("catch", "const class std::runtime_error &", 0x28, ["0x1400011c7"]),
        ("catch", "int", 0x24, ["0x1400011af"]),
        ("catch_all", None, None, ["0x1400011a8"]),
    ]
    seh = data["regions"]["items"][1:]
    assert all(item["function"] == hex(B + FH4_KAT_SEH) for item in seh)
    assert seh[0]["handlers"][0]["kind"] == "finally" and seh[1]["handlers"][0]["filter"] == "0x140018511"
    assert data["stats"] == {"functions_with_handlers": 2, "handler_routines": 2, "handler_routines_identified_by_name": 2,
                             "regions": 4, "runtime_functions": 2}  # fmt: skip
    assert data["summary"] == {"regions": 4, "by_source": {"msvc_fh4": 1, "x64_seh": 3},
                               "by_kind": {"catch": 2, "catch_all": 1, "except": 2, "finally": 1}, "funclets": 4}  # fmt: skip
    assert [(r["address"], r["resolved_name"], r["kind"], r["identified_by"]) for r in data["handler_routines"]] == [
        (hex(B + FH4_C_SPECIFIC_HANDLER), "__C_specific_handler", "seh", "name"),
        (hex(B + FH4_CXX_FRAME_HANDLER4), "__CxxFrameHandler4", "cxx4", "name"),
    ]
    assert data["problems"] == [] and data["x86_tables"] == []
    assert result["warnings"] == ["Unwind data read from the exception data directory at 0x140026030."]
    assert result["meta"]["truncated"] is False and result["meta"]["bytes_read"] > 0


def test_scan_pages_filters_and_includes_cleanups(ef):
    path = ef.file("fh4.exe", fh4_pe())
    paged = ef.ok("scan", path=path, limit=1, offset=1)
    assert paged["data"]["regions"]["returned"] == 1 and paged["data"]["regions"]["next_offset"] == 2
    assert paged["meta"]["truncated"] is True
    only = ef.ok("scan", path=path, function=hex(B + FH4_KAT_CXX))
    assert [item["source"] for item in only["data"]["regions"]["items"]] == ["msvc_fh4"]
    assert only["data"]["function"] == hex(B + FH4_KAT_CXX) and only["data"]["summary"]["regions"] == 1
    none = ef.ok("scan", path=path, function="0x1")
    assert none["data"]["regions"]["total"] == 0 and any("no recovered region" in w for w in none["warnings"])
    cleanups = ef.ok("scan", path=path, include_cleanups=True)
    assert cleanups["data"]["summary"]["by_kind"].get("cleanup", 0) > 0


def test_scan_fh3_through_exports_and_the_pdata_section(ef):
    data = ef.ok("scan", path=ef.file("fh3.exe", fh3_pe()))["data"]
    assert [item["source"] for item in data["regions"]["items"]].count("msvc_fh3") >= 1
    cxx = [item for item in data["regions"]["items"] if item["source"] == "msvc_fh3"]
    assert [h["type_name"] for h in cxx[0]["handlers"]] == ["const class std::runtime_error &", "int", None]
    assert {(r["name"], r["kind"]) for r in data["handler_routines"]} == {("__C_specific_handler", "seh"),
                                                                           ("__CxxFrameHandler3", "cxx3")}
    image, _ = fh4_image()
    fallback = ef.ok("scan", path=ef.file("nodir.exe", pe_file(image, FH4_SECTIONS, directories={1: (0x1A000, 40)})))
    assert fallback["data"]["summary"]["regions"] == 4
    assert not any("exception data directory" in warning for warning in fallback["warnings"])


def test_unnamed_handlers_are_identified_by_their_tables(ef):
    data = ef.ok("scan", path=ef.file("bare.exe", fh4_pe(names=None)))["data"]
    assert [item["source"] for item in data["regions"]["items"]] == ["msvc_fh4", "x64_seh", "x64_seh", "x64_seh"]
    assert data["stats"]["handler_routines_identified_by_structure"] == 2
    assert {r["identified_by"] for r in data["handler_routines"]} == {"structure"}


def test_unknown_handlers_and_bad_handler_data_are_reported(ef):
    image, directories = fh4_image(names=None)
    image[0x22024:0x22028] = b"\x00\x00\x01\x00"  # the scope table count becomes absurd
    image[0x22074] = 0x80  # FuncInfo4 header with the reserved bit
    result = ef.ok("scan", path=ef.file("bad.exe", pe_file(image, FH4_SECTIONS, directories=directories)))
    data = result["data"]
    assert data["regions"]["total"] == 0 and data["stats"]["unrecognised_handler_routines"] == 2
    assert any(w.startswith("2 handler routine(s) could not be identified") and "0x140001fb0, 0x140002f90" in w
               for w in result["warnings"])  # fmt: skip
    image, directories = fh4_image()
    image[0x22074] = 0x80
    data = ef.ok("scan", path=ef.file("bad2.exe", pe_file(image, FH4_SECTIONS, directories=directories)))["data"]
    assert data["problems"] == ["handler data of 0x140001150: FuncInfo4 header 0x80 has the reserved bit set (at 0x140022074)"]
    assert data["stats"]["problems"] == 1


def test_gs_only_handlers_and_callee_identification(ef):
    image, directories = fh4_image(names=None)
    exports = put_exports(image, 0x1B000, {"__GSHandlerCheck": FH4_CXX_FRAME_HANDLER4, "__C_specific_handler": 0x3000})
    directories[0] = exports
    image[FH4_C_SPECIFIC_HANDLER : FH4_C_SPECIFIC_HANDLER + 6] = b"\x90\xe8" + struct.pack("<i", 0x3000 - (FH4_C_SPECIFIC_HANDLER + 6))
    image[FH4_C_SPECIFIC_HANDLER + 6] = 0xC3  # nop; call __C_specific_handler; ret: identified by its callee
    data = ef.ok("scan", path=ef.file("gs.exe", pe_file(image, FH4_SECTIONS, directories=directories)))["data"]
    assert data["stats"]["gs_only_handlers"] == 1 and data["stats"]["handler_routines_identified_by_callee"] == 1
    assert [item["source"] for item in data["regions"]["items"]] == ["x64_seh"] * 3
    assert {(r["kind"], r["identified_by"], r["resolved_name"]) for r in data["handler_routines"]} == {
        ("seh", "callee", "__C_specific_handler"), ("gs", "name", "__GSHandlerCheck")}


def test_handler_thunks_through_jumps_and_slots(ef):
    image, directories = fh4_image(names=None)
    exports = put_exports(image, 0x1B000, {"__CxxFrameHandler4": 0x3100})
    directories[0] = exports
    image[FH4_CXX_FRAME_HANDLER4 : FH4_CXX_FRAME_HANDLER4 + 5] = b"\xe9" + struct.pack("<i", 0x3000 - (FH4_CXX_FRAME_HANDLER4 + 5))
    thunk(image, 0x3000, 0x3200)  # jmp [slot] whose slot holds the routine's address
    struct.pack_into("<Q", image, 0x3200, B + 0x3100)
    data = ef.ok("scan", path=ef.file("jumps.exe", pe_file(image, FH4_SECTIONS, directories=directories)))["data"]
    routine = {r["address"]: r for r in data["handler_routines"]}[hex(B + FH4_CXX_FRAME_HANDLER4)]
    assert routine["kind"] == "cxx4" and routine["identified_by"] == "name" and routine["resolved_name"] == "__CxxFrameHandler4"


def test_scan_without_exception_data(ef, tiny_pe):
    result = ef.ok("scan", path=tiny_pe)
    assert result["data"]["regions"]["total"] == 0
    assert any("has no exception directory and no .pdata section" in w for w in result["warnings"])
    listed = ef.ok("list_runtime_functions", path=tiny_pe)
    assert listed["data"]["exception_directory"] is None and listed["data"]["runtime_functions"]["total"] == 0
    parsed = ef.ok("parse_unwind_info", path=tiny_pe, address="0x140001000")
    assert parsed["data"]["matched"] is None and "no exception directory" in parsed["warnings"][0]


# ---------------------------------------------------------------------------
# scan: PE x86
# ---------------------------------------------------------------------------


def test_scan_x86_tables_are_unattributed(ef):
    result = ef.ok("scan", path=ef.file("x86.exe", x86_pe()))
    data = result["data"]
    assert data["format"]["machine"] == "x86" and data["collectors"] == ["x86_seh_tables"]
    items = data["regions"]["items"]
    assert [(item["source"], item["start"], item["state"], item["flags"]) for item in items] == [
        ("x86_eh4", "0x4011ff", 0, ["unattributed"]),
        ("x86_eh4", "0x4011ff", 1, ["unattributed"]),
        ("x86_eh4", "0x4011ff", 2, ["unattributed"]),
    ]
    assert items[0]["description"].startswith("table used at 0x4011ff (level 0): ")
    assert items[1]["handlers"][0] == {**items[1]["handlers"][0], "kind": "finally", "address": "0x40122a"}
    tables = {table["kind"]: table for table in data["x86_tables"]}
    assert tables["eh4"]["table"] == hex(X86_SCOPE_TABLE) and tables["eh4"]["entries"] == 3
    assert tables["cxx3"] == {"kind": "cxx3", "site": "0x414ab8", "table": hex(X86_FUNCINFO),
                              "handler": hex(X86_BASE + X86_CXX_FRAME_HANDLER3), "entries": 1, "owner_site": "0x401124"}
    assert data["stats"]["x86_safeseh_handlers"] == 1 and data["stats"]["x86_handler_routines"] == 2
    assert any("exception-flow.find_state_ranges" in w for w in result["warnings"])
    listed = ef.call("list_runtime_functions", path=ef.file("x86.exe", x86_pe()))
    assert listed["error"]["code"] == "unsupported_binary"


def test_scan_x86_problems(ef):
    image = sparse(X86_CHUNKS, 0x1D000)
    image[0x1B098 + 16 : 0x1B098 + 28] = struct.pack("<iII", 5, 0, 0)  # first scope record is invalid
    image[0x1B100:0x1B104] = b"\x00\x00\x00\x00"  # FuncInfo magic destroyed
    struct.pack_into("<I", image, 0x16800, 0x48)
    struct.pack_into("<II", image, 0x16840, 0x7FFF0000, 1)  # SEHandlerTable outside the image
    slots = put_imports(image, 0x16000, "VCRUNTIME140.dll", ["__CxxFrameHandler3"], pe32_plus=False)
    image[X86_CXX_FRAME_HANDLER3 : X86_CXX_FRAME_HANDLER3 + 6] = b"\xff\x25" + struct.pack(
        "<I", X86_BASE + slots["__CxxFrameHandler3"]
    )
    exports = put_exports(image, 0x17000, {"__SEH_prolog4": X86_SEH_PROLOG4})  # named: the table is read as EH4
    directories = {0: exports, 1: (0x16000, 40), 10: (0x16800, 0x48)}
    data = ef.ok("scan", path=ef.file("x86bad.exe", pe_file(
        image, X86_SECTIONS, machine=0x14C, base=X86_BASE, pe32_plus=False, directories=directories)))["data"]
    assert data["regions"]["total"] == 0
    assert data["problems"] == [
        "SafeSEH table: SEHandlerTable 0x7fff0000 is outside the image (at 0x416840)",
        "scope table 0x41b098: no plausible entries",
        "cxx3 table 0x41b100 (used at 0x414ab8): FuncInfo magic 0x00000000 is not 0x19930520-0x19930522 (at 0x41b100)",
    ]
    image = sparse([(0x1000, "c3")], 0x2000)
    result = ef.ok("scan", path=ef.file("x86none.exe", pe_file(image, [(".text", 0x1000, 0x1000, TEXT)], machine=0x14C,
                                                               base=X86_BASE, pe32_plus=False)))  # fmt: skip
    assert any(w.startswith("No _except_handler3/4") for w in result["warnings"])


def test_scan_x86_registration_without_a_scope_table(ef):
    image = sparse(X86_CHUNKS, 0x1D000)
    image[0x1B098:0x1B0CC] = bytes(0x34)  # the pushed table is not a scope table
    data = ef.ok("scan", path=ef.file("x86nt.exe", pe_file(image, X86_SECTIONS, machine=0x14C, base=X86_BASE,
                                                           pe32_plus=False)))  # fmt: skip
    assert data["data"]["stats"]["x86_registrations_without_a_scope_table"] == 1
    assert any("neither an EH3 nor an EH4 scope table" in w for w in data["warnings"])


# ---------------------------------------------------------------------------
# PE ARM64 and MinGW (built with the core's builders)
# ---------------------------------------------------------------------------


def arm64_thunk(address, slot):
    page = ((slot & ~0xFFF) - (address & ~0xFFF)) >> 12
    adrp = 0x90000010 | (page & 3) << 29 | ((page >> 2) & 0x7FFFF) << 5
    ldr = 0xF9400000 | ((slot & 0xFFF) // 8) << 10 | 16 << 5 | 16
    return struct.pack("<III", adrp, ldr, 0xD61F0000 | 16 << 5)


def arm64_pe(ef, *, corrupt_xdata=False, callee=False):
    arm64, cxx_eh, unwind = ef.core("arm64_unwind"), ef.core("cxx_eh"), ef.core("unwind_x64")
    image = bytearray(0x7000)
    scope = unwind.build_c_scope_table([unwind.CScopeRecord(0x1010, 0x1020, 0x1100, 0x1030),
                                        unwind.CScopeRecord(0x1040, 0x1050, 0x1180, 0)])  # fmt: skip
    xdata = arm64.build_arm64_xdata(0x80, bytes.fromhex("e1e3e3e4"), handler_rva=0x1F00, handler_data=scope)
    image[0x3000 : 0x3000 + len(xdata)] = xdata
    info = cxx_eh.FuncInfo(
        4, 0, 2,
        [cxx_eh.UnwindMapEntry(-1, 0x1500, cxx_eh.UW4_RVA), cxx_eh.UnwindMapEntry(0, 0, cxx_eh.UW4_NO_UW)],
        [cxx_eh.TryBlockMap(1, 1, 1, [cxx_eh.HandlerType(0, None, 0, 0x1400, header=0)], 0x3280)],
        [cxx_eh.IPStateEntry(0x1210, 0), cxx_eh.IPStateEntry(0x1220, 1), cxx_eh.IPStateEntry(0x1230, 0),
         cxx_eh.IPStateEntry(0x1240, -1)],
        offset=0x3200, unwind_map_addr=0x3220, try_block_map_addr=0x3240, ip_to_state_addr=0x3260,
        header=cxx_eh.FI4_UNWIND_MAP | cxx_eh.FI4_TRY_BLOCK_MAP, function_start=0x1200,
    )  # fmt: skip
    built = cxx_eh.build_funcinfo4(info)
    image[0x3200 : len(built)] = built[0x3200:]
    xdata2 = arm64.build_arm64_xdata(0x100, bytes.fromhex("e1e3e3e4"), handler_rva=0x1F80, handler_data=struct.pack("<I", 0x3200))
    image[0x3100 : 0x3100 + len(xdata2)] = xdata2
    if corrupt_xdata:
        image[0x3100:0x3104] = struct.pack("<I", 1 << 18)  # version 1: unsupported
    pdata = b"".join(struct.pack("<II", begin, unwind_data) for begin, unwind_data in (
        (0x1000, 0x3000), (0x1100, (0x20 // 4) << 2 | 1), (0x1180, (0x20 // 4) << 2 | 1), (0x1200, 0x3100),
        (0x1400, (0x40 // 4) << 2 | 1), (0x1500, (0x10 // 4) << 2 | 1)))  # fmt: skip
    image[0x5000 : 0x5000 + len(pdata)] = pdata
    slots = put_imports(image, 0x4000, "VCRUNTIME140.dll", ["__C_specific_handler"])
    image[0x1F00:0x1F0C] = arm64_thunk(B + 0x1F00, B + slots["__C_specific_handler"])
    exports = put_exports(image, 0x4400, {"__CxxFrameHandler4": 0x1F40 if callee else 0x1F80})
    if callee:  # the handler only branches to the named routine: bl __CxxFrameHandler4
        struct.pack_into("<I", image, 0x1F80, 0x94000000 | (((0x1F40 - 0x1F80) // 4) & 0x3FFFFFF))
    sections = [(".text", 0x1000, 0x2000, TEXT), (".rdata", 0x3000, 0x2000, RDATA), (".pdata", 0x5000, 0x30, RDATA)]
    return pe_file(image, sections, machine=0xAA64, directories={0: exports, 1: (0x4000, 40), 3: (0x5000, 0x30)})


def test_arm64_scan_list_and_parse(ef):
    path = ef.file("arm64.exe", arm64_pe(ef))
    data = ef.ok("scan", path=path)["data"]
    assert data["format"]["machine"] == "aarch64"
    assert spans(data) == [("arm64_seh", B + 0x1010, B + 0x1020), ("arm64_seh", B + 0x1040, B + 0x1050),
                           ("msvc_fh4", B + 0x1220, B + 0x1230)]  # fmt: skip
    assert {(r["resolved_name"], r["kind"]) for r in data["handler_routines"]} == {("__C_specific_handler", "seh"),
                                                                                    ("__CxxFrameHandler4", "cxx4")}
    with_cleanups = ef.ok("scan", path=path, include_cleanups=True)["data"]
    assert ("msvc_fh4", B + 0x1210, B + 0x1240) in spans(with_cleanups)
    rows = ef.ok("list_runtime_functions", path=path)["data"]["runtime_functions"]["items"]
    assert len(rows) == 6
    assert rows[0]["unwind_info"] == hex(B + 0x3000) and rows[0]["handler_kind"] == "seh" and rows[0]["end"] == hex(B + 0x1080)
    assert rows[1]["packed"] is True and rows[1]["size"] == 0x20 and rows[1]["handler"] is None
    parsed = ef.ok("parse_unwind_info", path=path, address=hex(B + 0x1210))["data"]
    assert parsed["matched"] == "code" and parsed["xdata"]["function_length"] == 0x100
    assert parsed["handler"]["kind"] == "cxx4" and parsed["handler"]["name"] == "__CxxFrameHandler4"
    assert any(line.startswith("FuncInfo4 at") for line in parsed["lines"])
    assert ef.ok("parse_unwind_info", path=path, address=hex(B + 0x3000))["data"]["matched"] == "unwind_info"
    assert ef.ok("parse_unwind_info", path=path, address=hex(B + 0x5008))["data"]["matched"] == "pdata_entry"
    leaf = ef.ok("parse_unwind_info", path=path, address=hex(B + 0x1700))
    assert leaf["data"]["matched"] is None and leaf["warnings"][0].startswith("no .pdata entry covers")
    bad = ef.ok("scan", path=ef.file("arm64bad.exe", arm64_pe(ef, corrupt_xdata=True)))["data"]
    assert bad["problems"] == ["RUNTIME_FUNCTION 0x140001200: unsupported ARM64 .xdata version 1 (at 0x140003100)"]
    row = ef.ok("list_runtime_functions", path=ef.file("arm64bad.exe", arm64_pe(ef, corrupt_xdata=True)))["data"]
    assert row["runtime_functions"]["items"][3]["error"].startswith("unsupported ARM64 .xdata version 1")


def mingw_pe(ef):
    eh_frame, unwind = ef.core("eh_frame"), ef.core("unwind_x64")
    image = bytearray(0x7000)
    sites = [eh_frame.CallSite(0x10, 0x8, 0x40, 1), eh_frame.CallSite(0x20, 0x8, 0x50, 0)]
    lsda = eh_frame.LSDA(0x3008, 0, 0xFF, 0x9B, 0x01, sites, [eh_frame.ActionRecord(0, 1, 0)], [B + 0x5000])
    raw = eh_frame.build_lsda(lsda, eh_frame.EncodingContext(data_addr=B, func_base=B + 0x1000))
    flags = unwind.UNW_FLAG_EHANDLER | unwind.UNW_FLAG_UHANDLER
    info = unwind.build_unwind_info(unwind.UnwindInfo(1, flags, 0, 0, [], handler_rva=0x1F00))
    image[0x3000 : 0x3000 + len(info)] = info
    image[0x3008 : len(raw)] = raw[0x3008:]
    image[0x4000:0x400C] = unwind.build_pdata([unwind.RuntimeFunction(0x1000, 0x1080, 0x3000)])
    struct.pack_into("<Q", image, 0x5000, B + 0x5100)  # .refptr._ZTIi -> _ZTIi (unnamed: read from the object)
    struct.pack_into("<QQ", image, 0x5100, 0, B + 0x5180)  # std::type_info: vtable, __name
    image[0x5180:0x5182] = b"i\0"
    plain = eh_frame.CIE("zR", 1, -8, 16, fde_encoding=0x1B, initial_instructions=bytes.fromhex("0c070890010000"))
    sjlj = eh_frame.CIE("zPLR", 1, -8, 16, fde_encoding=0x1B, lsda_encoding=0x1B, personality_encoding=0x9B,
                        personality=B + 0x5700, initial_instructions=b"")  # through a slot: SjLj, skipped
    gcc = eh_frame.CIE("zPLR", 1, -8, 16, fde_encoding=0x1B, lsda_encoding=0x1B, personality_encoding=0x1B,
                       personality=B + 0x1E80, initial_instructions=b"")  # direct: __gxx_personality_v0
    frame = eh_frame.build_eh_frame([plain, eh_frame.FDE(plain, B + 0x1100, 0x20, None), sjlj,
                                     eh_frame.FDE(sjlj, B + 0x1180, 0x20, B + 0x5600), gcc,
                                     eh_frame.FDE(gcc, B + 0x1200, 0x40, B + 0x5640)], B + 0x6000, terminator=True)
    image[0x6000 : 0x6000 + len(frame)] = frame
    struct.pack_into("<Q", image, 0x5700, B + 0x1E00)
    catch_all = eh_frame.LSDA(0, 0, 0xFF, 0x9B, 0x01, [eh_frame.CallSite(0x4, 0x8, 0x20, 1)], [eh_frame.ActionRecord(0, 1, 0)],
                              [0])  # fmt: skip
    raw = eh_frame.build_lsda(catch_all, eh_frame.EncodingContext(data_addr=B + 0x5640, func_base=B + 0x1200))
    image[0x5640 : 0x5640 + len(raw)] = raw
    exports = put_exports(image, 0x5400, {"__gxx_personality_seh0": 0x1F00, "__gxx_personality_sj0": 0x1E00,
                                          "__gxx_personality_v0": 0x1E80, "_ZTIi": 0x5100})
    sections = [(".text", 0x1000, 0x2000, TEXT), (".xdata", 0x3000, 0x100, RDATA), (".pdata", 0x4000, 0xC, RDATA),
                (".rdata", 0x5000, 0x800, RDATA), (".eh_frame", 0x6000, 0x100, RDATA)]  # fmt: skip
    return pe_file(image, sections, directories={0: exports, 3: (0x4000, 0xC)})


def test_mingw_gnu_seh_lsda_and_pe_eh_frame(ef):
    path = ef.file("mingw.exe", mingw_pe(ef))
    result = ef.ok("scan", path=path)
    data = result["data"]
    assert data["collectors"] == ["pe_unwind_data", "dwarf"]
    region, dwarf = data["regions"]["items"]
    assert (region["source"], region["start"], region["end"]) == ("gnu_seh_lsda", hex(B + 0x1010), hex(B + 0x1018))
    assert (dwarf["source"], dwarf["start"], dwarf["personality"]) == ("dwarf_lsda", hex(B + 0x1204), "__gxx_personality_v0")
    assert dwarf["handlers"][0]["kind"] == "catch_all"
    assert any("LSDAs interpreted by __gxx_personality_sj0" in w for w in result["warnings"])
    assert region["personality"] == "__gxx_personality_seh0" and region["state_label"] == "call site 0"
    assert region["handlers"][0]["kind"] == "catch" and region["handlers"][0]["type_name"] == "int"
    assert data["stats"]["fdes"] == 3 and data["stats"]["lsdas"] == 3
    assert any(w.startswith("DWARF pointer bases: textrel 0x140001000 (.text)") for w in result["warnings"])
    assert any("point at their landing pad" in w for w in result["warnings"])
    parsed = ef.ok("parse_unwind_info", path=path, address=hex(B + 0x1004))["data"]
    assert parsed["handler"]["kind"] == "gnu_seh" and len(parsed["handler_data"]["regions"]) == 1
    assert any(line.startswith("LSDA at") for line in parsed["lines"])


# ---------------------------------------------------------------------------
# list_runtime_functions and parse_unwind_info on x64
# ---------------------------------------------------------------------------


def test_list_runtime_functions_x64(ef):
    result = ef.ok("list_runtime_functions", path=ef.file("fh4.exe", fh4_pe()), limit=1)
    data = result["data"]
    assert data["exception_directory"] == {"address": hex(B + 0x26030), "size": 0x18, "source": "data_directory"}
    page = data["runtime_functions"]
    assert page["total"] == 2 and page["returned"] == 1 and result["meta"]["truncated"] is True
    assert page["items"][0] == {
        "begin": hex(B + FH4_KAT_CXX), "end": hex(B + 0x121F), "size": 0xCF, "entry": hex(B + 0x26030),
        "primary": hex(B + FH4_KAT_CXX), "unwind_info": hex(B + 0x22060), "indirect": False, "packed": False,
        "version": 1, "flags": ["ehandler", "uhandler"], "prolog_size": 0xF, "frame_register": None, "code_slots": 4,
        "handler": hex(B + FH4_CXX_FRAME_HANDLER4), "handler_kind": "cxx4", "error": None,
    }  # fmt: skip


def test_parse_unwind_info_x64(ef):
    path = ef.file("fh4.exe", fh4_pe())
    data = ef.ok("parse_unwind_info", path=path, address=hex(B + 0x1240))["data"]
    assert data["matched"] == "code" and data["runtime_function"]["begin"] == hex(B + FH4_KAT_SEH)
    (info,) = data["unwind_chain"]
    assert info["address"] == hex(B + 0x22018) and info["flags"] == ["ehandler", "uhandler"]
    assert [code["operation"] for code in info["codes"]] == ["alloc_small"]
    assert data["handler"] == {"address": hex(B + FH4_C_SPECIFIC_HANDLER), "name": None,
                               "resolved_name": "__C_specific_handler", "kind": "seh", "identified_by": "name"}
    assert len(data["handler_data"]["regions"]) == 3 and data["handler_data"]["error"] is None
    assert "3 scope record(s)" in data["lines"]
    assert any("through __C_specific_handler" in line for line in data["lines"])
    cxx = ef.ok("parse_unwind_info", path=path, address=hex(B + 0x26030), include_cleanups=True)["data"]
    assert cxx["matched"] == "pdata_entry" and cxx["handler"]["kind"] == "cxx4"
    assert {region["handlers"][0]["kind"] for region in cxx["handler_data"]["regions"]} >= {"catch", "cleanup"}
    assert ef.ok("parse_unwind_info", path=path, address=hex(B + 0x22060))["data"]["matched"] == "unwind_info"
    outside = ef.call("parse_unwind_info", path=path, address="0x10")
    assert outside["error"]["code"] == "invalid_input" and "outside the image" in outside["error"]["message"]


def test_parse_unwind_info_reports_bad_handler_data_and_chains(ef):
    unwind = ef.core("unwind_x64")
    image, directories = fh4_image()
    image[0x22024:0x22028] = b"\x00\x00\x01\x00"  # absurd scope table count: the handler is still named
    chained = unwind.build_unwind_info(unwind.UnwindInfo(1, unwind.UNW_FLAG_CHAININFO, 0, 0, [],
                                                         chained=unwind.RuntimeFunction(0x122C, 0x1273, 0x22018)))
    image[0x22200 : 0x22200 + len(chained)] = chained
    image[0x26048:0x26054] = struct.pack("<III", 0x1280, 0x1290, 0x22200)  # a chained fragment of kat_seh
    image[0x26054:0x26060] = struct.pack("<III", 0x1300, 0x1310, 0x22300)  # unwind info that cannot be parsed
    image[0x22300] = 0x07  # version 7
    directories[3] = (0x26030, 0x30)
    path = ef.file("chain.exe", pe_file(image, FH4_SECTIONS, directories=directories))
    data = ef.ok("parse_unwind_info", path=path, address=hex(B + 0x1240))["data"]
    assert data["handler_data"]["error"].startswith("scope table claims 65536 records")
    fragment = ef.ok("parse_unwind_info", path=path, address=hex(B + 0x1284))["data"]
    assert fragment["runtime_function"]["primary"] == hex(B + FH4_KAT_SEH) and len(fragment["unwind_chain"]) == 2
    assert fragment["unwind_chain"][0]["chained_to"]["begin"] == hex(B + FH4_KAT_SEH)
    broken = ef.ok("parse_unwind_info", path=path, address=hex(B + 0x1304))["data"]
    assert broken["runtime_function"]["error"].startswith("unsupported UNWIND_INFO version 7")
    scanned = ef.ok("scan", path=path)["data"]
    assert any(problem.startswith("RUNTIME_FUNCTION 0x140001300: unsupported UNWIND_INFO version 7") for problem in scanned["problems"])


# ---------------------------------------------------------------------------
# ELF: DWARF .eh_frame through PT_GNU_EH_FRAME, ARM EHABI through PT_ARM_EXIDX
# ---------------------------------------------------------------------------

ELF_BASE, FUNC, BAD_FUNC, PLAIN_FUNC = 0x400000, 0x401130, 0x401300, 0x401200
EH_FRAME, EH_FRAME_HDR, EXCEPT_TABLE, BAD_LSDA = 0x402000, 0x402400, 0x402100, 0x402180
SLOT_INT, SLOT_EXCEPTION, TYPEINFO_INT = 0x404200, 0x404208, 0x404100


def elf_x64(ef, *, dynamic=True, hdr=True):
    eh_frame, elf = ef.core("eh_frame"), ef.core("elf")
    memory = bytearray(0x5000)
    sites = [eh_frame.CallSite(0x04, 0x05, 0, 0), eh_frame.CallSite(0x10, 0x0A, 0x30, 1),
             eh_frame.CallSite(0x20, 0x05, 0x50, 0), eh_frame.CallSite(0x28, 0x04, 0x58, 7)]  # fmt: skip
    actions = [eh_frame.ActionRecord(0, 1, 1), eh_frame.ActionRecord(2, 3, 1), eh_frame.ActionRecord(4, 2, 0),
               eh_frame.ActionRecord(6, -1, 0)]  # fmt: skip
    lsda = eh_frame.LSDA(0, 0, 0xFF, 0x9B, 0x01, sites, actions, [SLOT_INT, 0, SLOT_EXCEPTION], [(-1, [1])])
    raw = eh_frame.build_lsda(lsda, eh_frame.EncodingContext(data_addr=EXCEPT_TABLE, func_base=FUNC))
    memory[EXCEPT_TABLE - ELF_BASE : EXCEPT_TABLE - ELF_BASE + len(raw)] = raw
    memory[BAD_LSDA - ELF_BASE : BAD_LSDA - ELF_BASE + 4] = b"\xff\xff\xff\x00"  # call-site encoding omit
    cxx = eh_frame.CIE("zPLR", 1, -8, 16, fde_encoding=0x1B, lsda_encoding=0x1B, personality_encoding=0x9B,
                       personality=0x404300, initial_instructions=bytes.fromhex("0c070890010000"))  # fmt: skip
    plain = eh_frame.CIE("zR", 1, -8, 16, fde_encoding=0x1B, initial_instructions=bytes.fromhex("0c070890010000"))
    frame = eh_frame.build_eh_frame([cxx, eh_frame.FDE(cxx, FUNC, 0x60, EXCEPT_TABLE),
                                     eh_frame.FDE(cxx, BAD_FUNC, 0x10, BAD_LSDA), plain,
                                     eh_frame.FDE(plain, PLAIN_FUNC, 0x20, None)], EH_FRAME, terminator=True)  # fmt: skip
    memory[EH_FRAME - ELF_BASE : EH_FRAME - ELF_BASE + len(frame)] = frame
    parsed = eh_frame.parse_eh_frame_section(frame, EH_FRAME)
    table = sorted((fde.initial_loc, EH_FRAME + fde.offset) for fde in parsed.fdes)
    table.append((0x401400, EH_FRAME + 0x80))  # listed in the header only, and not an FDE
    header_table = eh_frame.build_eh_frame_hdr(EH_FRAME, table, eh_frame.EncodingContext(data_addr=EH_FRAME_HDR))
    memory[EH_FRAME_HDR - ELF_BASE : EH_FRAME_HDR - ELF_BASE + len(header_table)] = header_table
    struct.pack_into("<Q", memory, SLOT_INT - ELF_BASE, TYPEINFO_INT)  # DW.ref._ZTIi -> _ZTIi
    struct.pack_into("<QQ", memory, TYPEINFO_INT - ELF_BASE, 0, TYPEINFO_INT + 0x80)  # type_info: vtable, __name
    memory[TYPEINFO_INT + 0x80 - ELF_BASE : TYPEINFO_INT + 0x82 - ELF_BASE] = b"i\0"
    struct.pack_into("<QQQQ", memory, 0x4600, 3, 0x404800, 0, 0)  # .dynamic: DT_PLTGOT, DT_NULL
    headers = [elf.ProgramHeader(elf.PT_LOAD, 0, ELF_BASE, 0x5000, 0x5000, 5)]
    if hdr:
        headers.append(elf.ProgramHeader(elf.PT_GNU_EH_FRAME, EH_FRAME_HDR - ELF_BASE, EH_FRAME_HDR, len(header_table),
                                         len(header_table), 4))  # fmt: skip
    if dynamic:
        headers.append(elf.ProgramHeader(elf.PT_DYNAMIC, 0x4600, ELF_BASE + 0x4600, 0x20, 0x20, 6))
    head = elf.build_elf_header(headers)
    memory[: len(head)] = head
    return bytes(memory)


def test_elf_eh_frame_lsdas(ef):
    result = ef.ok("scan", path=ef.file("cxx.elf", elf_x64(ef)))
    data = result["data"]
    assert data["format"] == {"container": "elf", "machine": "x86_64", "address_size": 8, "big_endian": False,
                              "image_base": "0x400000"}  # fmt: skip
    assert data["collectors"] == ["dwarf"]
    items = data["regions"]["items"]
    assert [(int(i["start"], 16), int(i["end"], 16), i["state"]) for i in items] == [(FUNC + 0x10, FUNC + 0x1A, 1),
                                                                                     (FUNC + 0x28, FUNC + 0x2C, 3)]
    pad = hex(FUNC + 0x30)
    assert [(h["address"], h["kind"], h["type_name"]) for h in items[0]["handlers"]] == [
        (pad, "catch", "int"),  # through the slot to the type_info object, whose name is demangled
        (pad, "catch", None),  # an unrelocated slot: nothing to read in the file
        (pad, "catch_all", None),
    ]
    assert items[1]["handlers"][0]["kind"] == "exception_spec" and items[1]["handlers"][0]["spec_types"] == ["int"]
    assert "LSDA 0x402180 of 0x401300: the call-site encoding cannot be omit (at 0x402180)" in data["problems"]
    assert any(p.startswith("FDE 0x402080 (listed in .eh_frame_hdr)") for p in data["problems"])
    assert data["stats"]["fdes"] == 3 and data["stats"]["lsdas"] == 2
    assert "DWARF pointer bases: textrel unknown, datarel 0x404800 (DT_PLTGOT)." in result["warnings"]
    assert any("located through .eh_frame_hdr" in w for w in result["warnings"])
    cleanups = ef.ok("scan", path=ef.file("cxx.elf", elf_x64(ef)), include_cleanups=True)["data"]
    assert [item["state"] for item in cleanups["regions"]["items"]] == [1, 2, 3]
    plain = ef.ok("scan", path=ef.file("nohdr.elf", elf_x64(ef, dynamic=False, hdr=False)))
    assert plain["data"]["collectors"] == [] and any("no PT_GNU_EH_FRAME" in w for w in plain["warnings"])
    assert ef.call("list_runtime_functions", path=ef.file("cxx.elf", elf_x64(ef)))["error"]["code"] == "unsupported_binary"


def test_elf_with_a_broken_eh_frame_hdr(ef):
    elf_bytes = bytearray(elf_x64(ef, dynamic=False))
    elf_bytes[EH_FRAME_HDR - ELF_BASE] = 9  # version 9
    result = ef.ok("scan", path=ef.file("badhdr.elf", bytes(elf_bytes)))
    assert result["data"]["problems"] == [".eh_frame_hdr at 0x402400: unsupported .eh_frame_hdr version 9 (at 0x402400)"]
    assert any(w.startswith("No protected regions were recovered") for w in result["warnings"])


def elf_arm(ef):
    arm_ehabi, eh_frame, elf = ef.core("arm_ehabi"), ef.core("eh_frame"), ef.core("elf")
    base = 0x8000
    memory = bytearray(0x3000)
    exidx_at, extab_at = 0x9000, 0x9100
    exidx = (arm_ehabi.build_exidx_entry(0x8001, exidx_at, extab=extab_at)
             + arm_ehabi.build_exidx_entry(0x8100, exidx_at + 8)
             + arm_ehabi.build_exidx_entry(0x8200, exidx_at + 16, extab=extab_at + 0x80)
             + arm_ehabi.build_exidx_entry(0x8300, exidx_at + 24, extab=extab_at + 0xC0))  # fmt: skip
    memory[exidx_at - base : exidx_at - base + len(exidx)] = exidx
    head = struct.pack("<II", (0x8800 - extab_at) & 0x7FFFFFFF, 0x00B0B0B0)
    lsda = eh_frame.LSDA(0, 0, 0xFF, 0x10, 0x01, [eh_frame.CallSite(0x4, 0x8, 0x20, 1)], [eh_frame.ActionRecord(0, 1, 0)],
                         [0xA100])  # fmt: skip
    raw = eh_frame.build_lsda(lsda, eh_frame.EncodingContext(address_size=4, data_addr=extab_at + 8, func_base=0x8000))
    memory[extab_at - base : extab_at - base + 8] = head
    memory[extab_at + 8 - base : extab_at + 8 - base + len(raw)] = raw
    memory[extab_at + 0x80 - base : extab_at + 0x84 - base] = struct.pack("<I", 0x8101B0B0)  # compact model, pr1
    memory[extab_at + 0xC0 - base : extab_at + 0xC4 - base] = struct.pack("<I", 0x8F000000)  # bad personality index
    headers = [elf.ProgramHeader(elf.PT_LOAD, 0, base, 0x3000, 0x3000, 5),
               elf.ProgramHeader(elf.PT_ARM_EXIDX, exidx_at - base, exidx_at, len(exidx), len(exidx), 4)]  # fmt: skip
    header = elf.build_elf_header(headers, is64=False, machine=elf.EM_ARM)
    memory[: len(header)] = header
    return bytes(memory)


def test_elf_arm_ehabi(ef):
    result = ef.ok("scan", path=ef.file("arm.elf", elf_arm(ef)))
    data = result["data"]
    assert data["format"]["machine"] == "arm" and data["format"]["address_size"] == 4
    (region,) = data["regions"]["items"]
    assert region["source"] == "arm_ehabi_lsda" and region["start"] == "0x8004" and region["end"] == "0x800c"
    assert data["stats"]["ehabi_compact_model_tables"] == 1 and data["stats"]["arm_exidx_entries"] == 4
    assert any("compact model" in w for w in result["warnings"])
    assert any("unknown compact model personality index 15" in problem for problem in data["problems"])


# ---------------------------------------------------------------------------
# empty, truncated, damaged and wrong-format input
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("tool", ["scan", "list_runtime_functions", "parse_unwind_info"])
def test_wrong_formats_are_refused(ef, tool):
    extra = {"address": "0x1000"} if tool == "parse_unwind_info" else {}
    for name, content in (("empty.bin", b""), ("garbage.bin", bytes(range(256)) * 4),
                          ("macho.bin", b"\xcf\xfa\xed\xfe" + bytes(60)), ("dos.exe", b"MZ" + bytes(62))):
        result = ef.call(tool, path=ef.file(name, content), **extra)
        assert result["ok"] is False and result["error"]["code"] == "unsupported_binary", (name, result["error"])
        assert result["data"] is None


def test_damaged_and_truncated_files(ef):
    damaged = bytearray(0x58)
    damaged[0:2] = b"MZ"
    damaged[0x3C:0x40] = (0x40).to_bytes(4, "little")
    damaged[0x40:0x44] = b"PE\0\0"  # no optional header
    result = ef.call("scan", path=ef.file("damaged.exe", bytes(damaged)))
    assert result["error"]["code"] == "analysis_failed" and "headers cannot be parsed" in result["error"]["message"]
    whole = fh4_pe()
    cut_table = ef.call("scan", path=ef.file("cut_table.exe", whole[:0x1A0]))
    assert cut_table["error"]["code"] == "analysis_failed" and "section table" in cut_table["error"]["message"]
    cut = ef.ok("scan", path=ef.file("cut.exe", whole[:0x600]))
    assert any("extend past the end of the file" in w for w in cut["warnings"])
    assert cut["data"]["regions"]["total"] == 0
    bad_elf = ef.call("scan", path=ef.file("bad.elf", b"\x7fELF\x03\x01" + bytes(58)))
    assert bad_elf["error"]["code"] == "analysis_failed" and "ELF" in bad_elf["error"]["message"]
    many = bytearray(whole[:0x400])
    struct.pack_into("<H", many, 0x46, 5000)  # NumberOfSections
    assert ef.call("scan", path=ef.file("many.exe", bytes(many)))["error"]["code"] == "analysis_failed"


def test_unsupported_pe_machines_and_huge_images(ef):
    image, directories = fh4_image()
    arm32 = pe_file(image, FH4_SECTIONS, machine=0x1C4, directories=directories)
    for tool in ("scan", "list_runtime_functions"):
        assert ef.call(tool, path=ef.file("arm32.exe", arm32))["error"]["code"] == "unsupported_binary"
    huge = pe_file(bytearray(0x2000), [(".text", 0x1000, 0x20000000, TEXT)])
    result = ef.call("scan", path=ef.file("huge.exe", huge))
    assert result["error"]["code"] == "limit_exceeded"


def test_broken_import_and_export_tables_are_tolerated(ef):
    image, directories = fh4_image()
    directories[0] = (0x26F00, 0x200)  # an export directory that runs off the image
    struct.pack_into("<IIIII", image, 0x26F14, 2, 2, 0x26FF0, 0x26FF8, 0x7FFFFFF0)
    data = ef.ok("scan", path=ef.file("badexp.exe", pe_file(image, FH4_SECTIONS, directories=directories)))
    assert data["data"]["summary"]["regions"] == 4
    assert any(w.startswith("the export table could not be read completely") for w in data["warnings"])
    image, directories = fh4_image(names=None)
    image += bytes(0x5CC)  # up to the end of the mapped .pdata section
    directories[1] = (0x275B8, 40)  # the second descriptor would lie past the end of the image
    struct.pack_into("<IIIII", image, 0x275B8, 0x26F00, 0, 0, 0, 0x26F00)
    data = ef.ok("scan", path=ef.file("badimp.exe", pe_file(image, FH4_SECTIONS, directories=directories)))
    assert any(w.startswith("the import table could not be read completely") for w in data["warnings"])


def test_a_pdata_that_cannot_be_read_is_an_analysis_failure_for_list_and_parse(ef, monkeypatch):
    path = ef.file("fh4.exe", fh4_pe())
    real = plugins.import_core
    unwind = real(adapter.PLUGIN_ID, adapter.PACKAGE, "unwind_x64")
    errors = real(adapter.PLUGIN_ID, adapter.PACKAGE, "errors")

    class Unwind:
        def __getattr__(self, name):
            return getattr(unwind, name)

        @staticmethod
        def parse_pdata(*args, **kwargs):
            raise errors.ParseError(".pdata holds too many entries", 0x10)

    def import_core(plugin_id, pkg, module=""):
        return Unwind() if module == "unwind_x64" else real(plugin_id, pkg, module)

    monkeypatch.setattr(plugins, "import_core", import_core)
    for tool, extra in (("list_runtime_functions", {}), ("parse_unwind_info", {"address": hex(B + 0x1240)})):
        result = ef.call(tool, path=path, **extra)
        assert result["error"]["code"] == "analysis_failed" and "(at 0x140000010)" in result["error"]["message"]
    scanned = ef.ok("scan", path=path)["data"]
    assert scanned["problems"] == ["x86_64 unwind data: .pdata holds too many entries (at offset 0x10)"]


def test_many_problems_are_capped(ef):
    image, directories = fh4_image()
    entries = b"".join(struct.pack("<III", 0x2000 + 16 * i, 0x2008 + 16 * i, 0x22300) for i in range(250))
    image[0x26100 : 0x26100 + len(entries)] = entries
    image[0x22300] = 0x07  # every entry's unwind info is version 7
    directories[3] = (0x26100, len(entries))
    result = ef.ok("scan", path=ef.file("problems.exe", pe_file(image, FH4_SECTIONS, directories=directories)))
    assert len(result["data"]["problems"]) == adapter.MAX_PROBLEMS and result["data"]["stats"]["problems"] == 250
    assert result["meta"]["truncated"] is True


# ---------------------------------------------------------------------------
# find_state_ranges (bn_analysis)
# ---------------------------------------------------------------------------


def block(start, end, successors, instructions):
    """A block from ``[(address, hex)]`` instructions; the bytes are their concatenation."""
    return {"start": hex(start), "end": hex(end), "successors": [hex(s) for s in successors],
            "instructions": [hex(address) for address, _ in instructions],
            "bytes_hex": "".join(code for _, code in instructions)}  # fmt: skip


def kat_seh_cfg():
    """kat_seh as Binary Ninja's bn_cfg/fetch_disassembly/bn_bytes_at would describe it (try levels 0 and 1)."""
    return {
        "function": hex(X86_KAT_SEH),
        "blocks": [
            block(0x4011FD, 0x40120D, [0x40120D], [(0x4011FD, "6a0c"), (0x4011FF, "6898b04100"), (0x401204, "e877010000"),
                                                   (0x401209, "8365fc00")]),  # and dword [ebp-4], 0
            block(0x40120D, 0x401218, [0x401218], [(0x40120D, "c745fc01000000"), (0x401214, "8b06"), (0x401216, "90"),
                                                   (0x401217, "90")]),  # mov dword [ebp-4], 1
            block(0x401218, 0x401222, [0x401222, 0x409999], [(0x401218, "8945fc"),  # mov [ebp-4], eax (eax = 0)
                                                             (0x40121B, "c745fcfeffffff")]),  # mov dword [ebp-4], -2
            block(0x401222, 0x401226, [], [(0x401222, "c3"), (0x401223, "909090")]),
        ],
        "register_values": [{"address": "0x401218", "register": "eax", "value": 0}],
    }


def test_state_runs_only(ef):
    result = ef.ok("find_state_ranges", analysis=kat_seh_cfg(), initial_state=-2)
    data = result["data"]
    assert [(r["start"], r["end"], r["state"]) for r in data["state_runs"]["items"]] == [
        ("0x4011fd", "0x40120d", -2), ("0x40120d", "0x401214", 0), ("0x401214", "0x40121b", 1),
        ("0x40121b", "0x401222", 0), ("0x401222", "0x401226", -2),
    ]
    assert [(s["address"], s["state"], s["source"]) for s in data["stores"]] == [
        ("0x401209", 0, "immediate"), ("0x40120d", 1, "immediate"), ("0x401218", 0, "register"),
        ("0x40121b", -2, "immediate"),
    ]
    assert data["table"] is None and data["regions"] == [] and data["blocks"] == 4
    assert any("1 successor edge(s)" in w for w in result["warnings"])
    assert result["meta"]["analysis_source"] == "caller_supplied"


def test_state_ranges_with_the_eh4_table(ef):
    path = ef.file("x86.exe", x86_pe())
    result = ef.ok("find_state_ranges", analysis=kat_seh_cfg(), path=path, table=hex(X86_SCOPE_TABLE), table_kind="eh4")
    data = result["data"]
    assert data["initial_state"] == -2 and data["table"]["kind"] == "eh4" and data["table"]["entries"] == 2
    assert [(r["source"], r["start"], r["end"], r["state"], r["flags"], r["function"]) for r in data["regions"]] == [
        ("x86_eh4", "0x40120d", "0x401222", 0, [], hex(X86_KAT_SEH)),
        ("x86_eh4", "0x401214", "0x40121b", 1, [], hex(X86_KAT_SEH)),
    ]
    assert data["regions"][1]["handlers"][0]["kind"] == "finally"
    assert any(line.startswith("2 try level(s)") for line in data["table"]["lines"])


def test_state_ranges_extend_a_table_and_fall_back_to_whole_functions(ef):
    path = ef.file("x86.exe", x86_pe())
    analysis = kat_seh_cfg()
    analysis["blocks"][1]["bytes_hex"] = "c745fc02000000" + "8b069090"  # stores level 2: all three levels are used
    data = ef.ok("find_state_ranges", analysis=analysis, path=path, table=hex(X86_SCOPE_TABLE), table_kind="eh4")["data"]
    assert data["table"]["entries"] == 3
    analysis["blocks"][1]["bytes_hex"] = "c745fc05000000" + "8b069090"  # level 5: more than the table holds
    result = ef.ok("find_state_ranges", analysis=analysis, path=path, table=hex(X86_SCOPE_TABLE), table_kind="eh4")
    assert result["data"]["table"]["entries"] == 3  # the table cannot be read that far: it keeps what it has
    no_stores = {"function": hex(X86_KAT_CXX), "blocks": [block(X86_KAT_CXX, X86_KAT_CXX + 12, [], [
        (X86_KAT_CXX, "6a24"), (X86_KAT_CXX + 2, "b8a54a4100"), (X86_KAT_CXX + 7, "e812020000")])]}
    result = ef.ok("find_state_ranges", analysis=no_stores, path=path, table=hex(X86_FUNCINFO), table_kind="funcinfo",
                   include_cleanups=True)  # fmt: skip
    data = result["data"]
    assert data["state_runs"]["total"] == 0 and data["table"]["kind"] == "funcinfo"
    assert {region["source"] for region in data["regions"]} == {"msvc_fh3"}
    assert all("approximate" in region["flags"] for region in data["regions"])
    cxx = [region for region in data["regions"] if region["handlers"][0]["kind"] != "cleanup"][0]
    assert [h["type_name"] for h in cxx["handlers"]] == ["const class std::runtime_error &", "int", None]
    assert any("stores the EH state" in w for w in result["warnings"])
    assert any("cover the whole supplied function" in w for w in result["warnings"])


def test_state_ranges_unresolved_register_store_and_unused_path(ef):
    analysis = kat_seh_cfg()
    del analysis["register_values"]
    result = ef.ok("find_state_ranges", analysis=analysis, path=TINY_PE)
    assert result["data"]["unresolved_register_stores"] == ["0x401218"]
    assert any("register store(s)" in w for w in result["warnings"])
    assert any("path is only used to read a table" in w for w in result["warnings"])


@pytest.mark.parametrize(
    "change, arguments, fragment",
    [
        (lambda a: a.update(function="0x401300"), {}, "is not the start of any supplied block"),
        (lambda a: a["blocks"][0].update(end=a["blocks"][0]["start"]), {}, "not after its start"),
        (lambda a: a["blocks"].append(dict(a["blocks"][0])), {}, "two supplied blocks start at"),
        (lambda a: a["blocks"][0].update(bytes_hex="6a0c"), {}, "holds 2 bytes but the block spans 16"),
        (lambda a: a["blocks"][0].update(instructions=["0x4011ff"]), {}, "must start at the block start"),
        (lambda a: None, {"table": "0x41b098"}, "table and table_kind go together"),
        (lambda a: None, {"table": "0x41b098", "table_kind": "eh4"}, "table needs path"),
        (lambda a: a["blocks"][0].update(bytes_hex="zz"), {}, "invalid arguments"),
    ],
)
def test_state_ranges_input_errors(ef, change, arguments, fragment):
    analysis = kat_seh_cfg()
    change(analysis)
    result = ef.call("find_state_ranges", analysis=analysis, **arguments)
    assert result["error"]["code"] == "invalid_input" and fragment in result["error"]["message"], result["error"]


def test_state_ranges_table_errors(ef):
    x86 = ef.file("x86.exe", x86_pe())
    for table, kind, fragment in ((0x10, "eh4", "outside the image"), (X86_FUNCINFO, "eh3", "no plausible EH3"),
                                  (X86_SCOPE_TABLE, "funcinfo", "no valid funcinfo table")):
        result = ef.call("find_state_ranges", analysis=kat_seh_cfg(), path=x86, table=hex(table), table_kind=kind)
        assert result["error"]["code"] == "invalid_input" and fragment in result["error"]["message"], result["error"]
    x64 = ef.call("find_state_ranges", analysis=kat_seh_cfg(), path=ef.file("fh4.exe", fh4_pe()), table="0x140001000",
                  table_kind="eh4")  # fmt: skip
    assert x64["error"]["code"] == "unsupported_binary"


# ---------------------------------------------------------------------------
# real system binaries (opt-in: BN_ORCH_REAL_BINARIES=1)
# ---------------------------------------------------------------------------

SYSTEM32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
SYSWOW64 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "SysWOW64")


def real(plugin_registry, *paths):
    found = [path for path in paths if os.path.isfile(path)]
    if not found:
        pytest.skip("no Windows system binary on this machine")
    roots = tuple(sorted({os.path.dirname(path) for path in found}))
    return plugin_registry("exception-flow", allowed_roots=roots), found


@requires_real_binaries
def test_real_x64_system_binaries(plugin_registry):
    registry, found = real(plugin_registry, os.path.join(SYSTEM32, "notepad.exe"), os.path.join(SYSTEM32, "cmd.exe"))
    for path in found:
        result = registry.dispatch("exception-flow.scan", {"path": path, "limit": 5})
        assert result["ok"] is True, result["error"]
        data = result["data"]
        assert data["format"]["container"] == "pe" and data["format"]["machine"] == "x86_64"
        assert data["collectors"] == ["pe_unwind_data"] and data["stats"]["runtime_functions"] > 100
        assert data["summary"]["regions"] > 0 and data["problems"] == []
        assert "__C_specific_handler" in {routine["resolved_name"] for routine in data["handler_routines"]}
        listed = registry.dispatch("exception-flow.list_runtime_functions", {"path": path, "limit": 5})
        assert listed["data"]["runtime_functions"]["total"] == data["stats"]["runtime_functions"]
        region = data["regions"]["items"][0]
        parsed = registry.dispatch("exception-flow.parse_unwind_info", {"path": path, "address": region["function"]})
        assert parsed["data"]["matched"] == "code" and parsed["data"]["handler"]["kind"] in ("seh", "cxx3", "cxx4")


@requires_real_binaries
def test_real_x86_system_binaries(plugin_registry):
    registry, found = real(plugin_registry, os.path.join(SYSWOW64, "notepad.exe"), os.path.join(SYSWOW64, "cmd.exe"))
    for path in found:
        result = registry.dispatch("exception-flow.scan", {"path": path})
        assert result["ok"] is True, result["error"]
        data = result["data"]
        assert data["format"]["machine"] == "x86" and data["x86_tables"]
        assert all("unattributed" in item["flags"] for item in data["regions"]["items"])


def test_arm64_handler_identified_by_its_callee(ef):
    data = ef.ok("scan", path=ef.file("arm64c.exe", arm64_pe(ef, callee=True)))["data"]
    routine = {r["address"]: r for r in data["handler_routines"]}[hex(B + 0x1F80)]
    assert (routine["kind"], routine["identified_by"], routine["resolved_name"]) == ("cxx4", "callee", "__CxxFrameHandler4")


def test_x64_handlers_identified_through_call_slots(ef):
    image, directories = fh4_image(names=None)
    slots = put_imports(image, 0x1A000, "VCRUNTIME140.dll", ["__C_specific_handler"])
    directories[1] = (0x1A000, 40)
    at = FH4_C_SPECIFIC_HANDLER  # call [__imp___C_specific_handler]; ret
    image[at : at + 7] = b"\xff\x15" + struct.pack("<i", slots["__C_specific_handler"] - (at + 6)) + b"\xc3"
    directories[0] = put_exports(image, 0x1B000, {"__CxxFrameHandler4": 0x3100})
    at = FH4_CXX_FRAME_HANDLER4  # jmp $ (ignored); call [slot] whose slot holds the routine's address
    image[at : at + 11] = b"\xe9\xfb\xff\xff\xff\xff\x15" + struct.pack("<i", 0x3200 - (at + 11))
    struct.pack_into("<Q", image, 0x3200, B + 0x3100)
    data = ef.ok("scan", path=ef.file("slots.exe", pe_file(image, FH4_SECTIONS, directories=directories)))["data"]
    routines = {r["address"]: (r["kind"], r["identified_by"], r["resolved_name"]) for r in data["handler_routines"]}
    assert routines == {hex(B + FH4_C_SPECIFIC_HANDLER): ("seh", "callee", "__C_specific_handler"),
                        hex(B + FH4_CXX_FRAME_HANDLER4): ("cxx4", "callee", "__CxxFrameHandler4")}
    assert data["summary"]["regions"] == 4


def test_entry_limits_are_reported_as_truncation(ef, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_ENTRIES", 1)
    result = ef.ok("scan", path=ef.file("fh4.exe", fh4_pe()))
    assert result["meta"]["truncated"] is True
    assert any("only the first 1 of 2 RUNTIME_FUNCTION entries were decoded" in w for w in result["warnings"])
    listed = ef.ok("list_runtime_functions", path=ef.file("arm64.exe", arm64_pe(ef)))
    assert listed["meta"]["truncated"] is True and listed["data"]["runtime_functions"]["total"] == 1


def test_elf_with_a_corrupt_record_recovers_fdes_from_the_header(ef):
    data = bytearray(elf_x64(ef))
    eh_frame = ef.core("eh_frame")
    parsed = eh_frame.parse_eh_frame_section(bytes(data[EH_FRAME - ELF_BASE : EH_FRAME - ELF_BASE + 0x100]), EH_FRAME)
    second = sorted(fde.offset for fde in parsed.fdes)[1]
    struct.pack_into("<I", data, EH_FRAME - ELF_BASE + second, 0xFFFFFF00)  # runs past the data: the scan stops
    result = ef.ok("scan", path=ef.file("corrupt.elf", bytes(data)))["data"]
    assert any(problem.startswith(".eh_frame record at") for problem in result["problems"])
    assert result["stats"]["fdes_from_eh_frame_hdr"] >= 1


def test_x86_eh3_helper_reads_the_table_as_eh3(ef):
    image = sparse(X86_CHUNKS, 0x1D000)
    directories = {0: put_exports(image, 0x17000, {"__SEH_prolog": X86_SEH_PROLOG4})}
    data = ef.ok("scan", path=ef.file("x86eh3.exe", pe_file(image, X86_SECTIONS, machine=0x14C, base=X86_BASE,
                                                            pe32_plus=False, directories=directories)))["data"]
    assert "scope table 0x41b098: no plausible entries" in data["problems"]  # an EH4 table read as EH3


# ---------------------------------------------------------------------------
# hardening: hostile headers, eh4_common stubs, EHABI personalities, problem caps
# ---------------------------------------------------------------------------


def test_elf_with_a_huge_p_memsz_reads_a_bounded_window(ef):
    data = bytearray(elf_x64(ef))
    phoff = struct.unpack_from("<Q", data, 0x20)[0]
    for index in range(2):  # PT_LOAD and PT_GNU_EH_FRAME claim 4 EiB of zero-filled memory
        struct.pack_into("<Q", data, phoff + 56 * index + 40, 1 << 62)
    result = ef.ok("scan", path=ef.file("hugemem.elf", bytes(data)))
    assert [(int(i["start"], 16), i["state"]) for i in result["data"]["regions"]["items"]] == [(FUNC + 0x10, 1), (FUNC + 0x28, 3)]


@pytest.mark.parametrize("image_base", [0xFFFFFFFFFFFFF000, 0xFFFFFFFF00001000])
def test_an_image_base_that_wraps_past_2_64_is_refused(ef, image_base):
    image, directories = fh4_image()
    path = ef.file("wrap.exe", pe_file(image, FH4_SECTIONS, directories=directories, base=image_base))
    for tool, extra in (("scan", {}), ("list_runtime_functions", {}), ("parse_unwind_info", {"address": "0x10"})):
        result = ef.call(tool, path=path, **extra)
        assert result["error"]["code"] == "analysis_failed" and "below 2**64" in result["error"]["message"], result["error"]
    highest = 0xFFFFFFFF00000000  # the highest base whose RVA space still fits
    data = ef.ok("scan", path=ef.file("top.exe", pe_file(image, FH4_SECTIONS, directories=directories, base=highest)))
    assert data["data"]["format"]["image_base"] == hex(highest) and data["data"]["summary"]["regions"] == 4


STUB, REGISTRATION, COPIED_TABLE = 0x1340, 0x1300, 0x1B300


@pytest.mark.parametrize("how", ["call_slot", "thunk", "export"])
def test_x86_eh4_common_callers_are_the_registered_stubs(ef, how):
    """A dynamic-CRT image registers its local _except_handler4 stub, which calls _except_handler4_common."""
    image = sparse(X86_CHUNKS, 0x1D000)
    del image[0x1380:0x138C]  # no __SEH_prolog4 to find the handler through
    image[0x1380:0x1380] = bytes(12)
    image[COPIED_TABLE : COPIED_TABLE + 0x34] = image[0x1B098 : 0x1B098 + 0x34]  # an EH4 table only the stub uses
    image[REGISTRATION : REGISTRATION + 12] = b"\x68" + struct.pack("<I", X86_BASE + COPIED_TABLE) + b"\x68" + struct.pack(
        "<I", X86_BASE + STUB) + b"\x90\x90"  # push table; push handler (no fs:[0] access: only a known handler counts)
    directories = {}
    call_at = STUB + 5
    if how == "export":
        directories[0] = put_exports(image, 0x17000, {"_except_handler4_common": 0x1370})
        image[call_at : call_at + 5] = b"\xe8" + struct.pack("<i", 0x1370 - (call_at + 5))
    else:
        slot = put_imports(image, 0x16000, "msvcrt.dll", ["_except_handler4_common"], pe32_plus=False)["_except_handler4_common"]
        directories[1] = (0x16000, 40)
        if how == "call_slot":
            image[call_at : call_at + 6] = b"\xff\x15" + struct.pack("<I", X86_BASE + slot)
        else:
            image[0x1360:0x1366] = b"\xff\x25" + struct.pack("<I", X86_BASE + slot)  # the import thunk
            image[call_at : call_at + 5] = b"\xe8" + struct.pack("<i", 0x1360 - (call_at + 5))
    image[STUB : STUB + 5] = b"\x8b\xff\x55\x8b\xec"  # mov edi, edi (hot-patch prologue); push ebp; mov ebp, esp
    data = ef.ok("scan", path=ef.file("eh4common.exe", pe_file(image, X86_SECTIONS, machine=0x14C, base=X86_BASE,
                                                               pe32_plus=False, directories=directories)))["data"]
    tables = [table for table in data["x86_tables"] if table["table"] == hex(X86_BASE + COPIED_TABLE)]
    assert tables == [{"kind": "eh4", "site": hex(X86_BASE + REGISTRATION), "table": hex(X86_BASE + COPIED_TABLE),
                       "handler": hex(X86_BASE + STUB), "entries": 3, "owner_site": None}]


def test_x86_eh4_common_without_callers_finds_nothing(ef):
    image = sparse([(0x1000, "c3")], 0x18000)
    directories = {0: put_exports(image, 0x17000, {"_except_handler4_common": 0x1000})}
    sections = [(".text", 0x1000, 0x1000, TEXT), (".rdata", 0x17000, 0x1000, RDATA)]
    lonely = pe_file(image, sections, machine=0x14C, base=X86_BASE, pe32_plus=False, directories=directories)
    result = ef.ok("scan", path=ef.file("lonely.exe", lonely))
    assert result["data"]["stats"]["x86_handler_routines"] == 0
    assert adapter._eh4_common_stubs(None, None, [], [], None) == []


def test_arm_ehabi_lsdas_of_an_incompatible_personality_are_skipped(ef, monkeypatch):
    monkeypatch.setattr(adapter._ElfImage, "name_at", lambda self, addr: "__gxx_personality_sj0")
    result = ef.ok("scan", path=ef.file("arm.elf", elf_arm(ef)))
    assert result["data"]["regions"]["total"] == 0 and result["data"]["stats"]["lsdas_with_an_incompatible_personality"] == 1
    assert any(w.startswith("LSDAs interpreted by __gxx_personality_sj0") for w in result["warnings"])


def test_list_runtime_functions_marks_dropped_problems(ef):
    image, directories = fh4_image()
    entries = b"".join(struct.pack("<III", 0x2000 + 16 * i, 0x2008 + 16 * i, 0x22300) for i in range(250))
    image[0x26100 : 0x26100 + len(entries)] = entries
    image[0x22300] = 0x07  # every entry's unwind info is version 7
    directories[3] = (0x26100, len(entries))
    result = ef.ok("list_runtime_functions", path=ef.file("problems.exe", pe_file(image, FH4_SECTIONS, directories=directories)),
                   limit=2000)  # fmt: skip
    assert len(result["data"]["problems"]) == adapter.MAX_PROBLEMS and result["meta"]["truncated"] is True
    assert any(w == f"only the first {adapter.MAX_PROBLEMS} of 250 problems are listed" for w in result["warnings"])


@pytest.mark.parametrize("arguments", [
    {}, {"path": 7}, {"path": ""}, {"path": "relative.exe"}, {"path": "C:/no/such/file.exe"},
    {"path": TINY_PE, "limit": 0}, {"path": TINY_PE, "offset": -1}, {"path": TINY_PE, "bogus": 1},
    {"path": TINY_PE, "function": "nope"}, {"path": TINY_PE, "include_cleanups": "yes"},
])  # fmt: skip
def test_hostile_scan_arguments_are_input_errors(ef, arguments):
    result = ef.call("scan", **arguments)
    assert result["ok"] is False and result["data"] is None
    assert result["error"]["code"] in ("invalid_input", "invalid_path", "file_not_found", "access_denied"), result["error"]


def test_a_directory_and_an_oversized_file_are_refused(ef, plugin_registry, tmp_path):
    for tool, extra in (("scan", {}), ("list_runtime_functions", {}), ("parse_unwind_info", {"address": "0x1000"})):
        result = ef.call(tool, path=str(tmp_path), **extra)
        assert result["ok"] is False and result["error"]["code"] == "invalid_path", result["error"]
    small = plugin_registry("exception-flow", max_file_bytes=1024)
    big = ef.file("big.exe", fh4_pe())
    result = small.dispatch("exception-flow.scan", {"path": big})
    assert result["ok"] is False and result["error"]["code"] == "limit_exceeded", result["error"]


# ---------------------------------------------------------------------------
# the mapped-image helpers on their own (defensive paths a valid file never takes)
# ---------------------------------------------------------------------------


def images(ef):
    """``(core, context)`` for building the adapter's image wrappers directly."""
    from bn_orchestrator.adapters.base import CallContext

    ctx = CallContext("exception-flow.scan", RAW_BYTES)
    return adapter._Core(ctx), ctx


def test_where_turns_offsets_into_addresses(ef):
    core, _ctx = images(ef)
    located = core.ParseError("bad record", 0x10)
    assert adapter._where(located, 0x401000) == "bad record (at 0x401010)"
    assert adapter._where(located, None) == str(located)  # no base: the core's own wording
    assert adapter._where(core.ParseError("bad record"), 0x401000) == "bad record"


def test_section_names_from_the_coff_string_table(ef):
    core, _ctx = images(ef)
    data = b"\x00" * 8 + b".eh_frame\x00"
    assert adapter._section_name(core, data, b"/0\x00\x00\x00\x00\x00\x00", 8) == ".eh_frame"
    assert adapter._section_name(core, data, b"/99", 8) == "/99"  # beyond the data: the label stays
    assert adapter._section_name(core, data, b"/1", None) == "/1"  # no string table
    assert adapter._section_name(core, b"\x00" * 8 + b"\x00", b"/0", 8) == "/0"  # an empty name: the label stays


def test_pe_image_reads_outside_the_image_are_empty(ef):
    core, ctx = images(ef)
    image = adapter._PeImage(core, fh4_pe(), "fh4.exe", ctx)
    assert image.read(B - 1, 4) == b"" and image.read(B + 0x1000, 0) == b""
    assert image.read(B + 0x1000, 4) != b""
    beyond = B + 0x10000000
    assert image.window(beyond) == (beyond, b"")  # outside every section: a bounded read of nothing
    assert image._cstring(0x7FFFFFFF) is None


def test_elf_image_reads_outside_its_segments_are_empty(ef):
    core, _ctx = images(ef)
    image = adapter._ElfImage(core, elf_x64(ef), "cxx.elf")
    assert image.read(0x10, 4) == b"" and image.read(ELF_BASE, 0) == b""
    assert image.read(ELF_BASE, 4) == b"\x7fELF"
    assert image.window(0x10) == (0x10, b"")


# ---------------------------------------------------------------------------
# resource bounds: overlapping sections, cached windows, windowed scans
# ---------------------------------------------------------------------------


def test_overlapping_executable_sections_merge_into_disjoint_code_ranges(ef):
    core, ctx = images(ef)
    image = bytearray(0x20000)
    image[0x1000:0x1010] = b"\x55\x8b\xec" + b"\x90" * 12 + b"\xc3"
    sections = [(f".t{index}", 0x1000, 0x8000, 0x60000020) for index in range(8)]  # 8 copies of one range
    sections += [(".u", 0x2000, 0x8000, 0x60000020),  # strictly overlapping: merged into the same range
                 (".v", 0xA000, 0x1000, 0x60000020),  # adjacent to the merged range: stays a range of its own
                 (".d", 0xC000, 0x1000, 0x40000040)]  # not executable
    pe = adapter._PeImage(core, pe_file(image, sections), "overlap.exe", ctx)
    assert pe._code == [(0x1000, 0xA000), (0xA000, 0xB000)]
    ranges = pe.code_ranges()
    assert sum(len(code) for _, code in ranges) <= len(pe.image)
    assert pe.is_code(B + 0x1000) and pe.is_code(B + 0x9FFF) and not pe.is_code(B + 0xC000)
    assert ranges[0][1][:3] == b"\x55\x8b\xec"


def test_adjacent_executable_sections_stay_apart(ef):
    core, ctx = images(ef)
    image = bytearray(0x10000)
    sections = [(".a", 0x1000, 0x1000, 0x60000020), (".b", 0x2000, 0x1000, 0x60000020)]
    pe = adapter._PeImage(core, pe_file(image, sections), "adjacent.exe", ctx)
    assert pe._code == [(0x1000, 0x2000), (0x2000, 0x3000)]


def test_windows_are_views_of_the_image_not_copies(ef):
    core, ctx = images(ef)
    pe = adapter._PeImage(core, fh4_pe(), "fh4.exe", ctx)
    section = next(item for item in pe.sections if item.extent)
    start, data = pe.window(B + section.va)
    assert isinstance(data, memoryview) and data.obj is pe.image and start == B + section.va
    assert bytes(data) == pe.read(B + section.va, section.extent)
    assert pe.window(B + section.va)[1] is data  # cached per section
    elf = adapter._ElfImage(core, elf_x64(ef), "cxx.elf")
    start, data = elf.window(ELF_BASE)
    assert isinstance(data, memoryview) and data.obj is elf.data
    segment = elf.load_at(ELF_BASE)
    assert bytes(data) == elf.read(segment.vaddr, min(segment.filesz, adapter.MAX_IMAGE_BYTES))


class _Clock:
    """A stand-in context whose deadline can be passed on demand."""

    def __init__(self):
        self.expired = False
        self.checks = 0

    def check(self):
        from bn_orchestrator.errors import DeadlineExceededError

        self.checks += 1
        if self.expired:
            raise DeadlineExceededError("exception-flow.scan timed out")


def test_windowed_scans_find_exactly_what_whole_buffer_scans_find(monkeypatch):
    import random

    monkeypatch.setattr(adapter, "SCAN_WINDOW", 64)
    rng = random.Random(7)
    buffer = bytearray(rng.randrange(256) for _ in range(4096))
    for window in range(64, 4096, 512):  # plant matches across window edges
        for back in range(1, 11):
            at = window - back
            buffer[at:at + 10] = b"\x68" + bytes(4) + b"\xe8" + bytes(4)
        buffer[window - 3:window + 3] = b"\xff\x15\x01\x02\x03\x04"
    code = bytes(buffer)
    clock = _Clock()
    for pattern, reach in ((adapter._PUSH_CALL, adapter._PUSH_CALL_REACH), (adapter._CALL_REL32, adapter._CALL_REL32_REACH)):
        windowed = [(match.start(), match.group(1)) for match in adapter._lookahead_matches(pattern, code, reach, clock)]
        assert windowed == [(match.start(), match.group(1)) for match in pattern.finditer(code)]
    for needle in (b"\xff\x15\x01\x02\x03\x04", b"\xe8", b"\x00\x00"):
        naive, position = [], code.find(needle)
        while position >= 0:
            naive.append(position)
            position = code.find(needle, position + 1)
        assert list(adapter._find_all(code, needle, clock)) == naive
    assert clock.checks >= 4096 // 64
    assert list(adapter._find_all(b"", b"\xe8", clock)) == []


def test_windowed_scans_stop_at_the_deadline():
    from bn_orchestrator.errors import DeadlineExceededError

    clock = _Clock()
    clock.expired = True
    with pytest.raises(DeadlineExceededError):
        next(adapter._lookahead_matches(adapter._CALL_REL32, b"\xe8" * 64, adapter._CALL_REL32_REACH, clock))
    with pytest.raises(DeadlineExceededError):
        next(adapter._find_all(b"\xe8" * 64, b"\xe8", clock))


# ---------------------------------------------------------------------------
# regressions: hostile section names, address-space ends, silent caps, deadlines, mapped-size limit
# ---------------------------------------------------------------------------


def test_section_names_with_non_ascii_digits_keep_their_label(ef):
    core, _ctx = images(ef)
    data = b"\x00" * 8 + b".eh_frame\x00"
    # Latin-1 superscripts pass str.isdigit() but int() refuses them: the raw label stays, nothing raises
    assert adapter._section_name(core, data, b"/\xb2\x00\x00\x00\x00\x00\x00", 8) == "/\xb2"
    assert adapter._section_name(core, data, b"/\xb9\xb3", 8) == "/\xb9\xb3"
    image = bytearray(0x3000)
    sections = [(".text", 0x1000, 0x1000, TEXT), (".data", 0x2000, 0x1000, RWDATA)]
    raw = bytearray(pe_file(image, sections))
    coff = 0x44
    struct.pack_into("<I", raw, coff + 8, len(raw))  # PointerToSymbolTable: a COFF string table follows
    table = coff + 20 + struct.unpack_from("<H", raw, coff + 16)[0]
    raw[table + 40 : table + 48] = b"/\xb2" + bytes(6)  # the second section's name
    result = ef.ok("scan", path=ef.file("superscript.exe", bytes(raw) + struct.pack("<I", 4)))
    assert result["data"]["format"]["machine"] == "x86_64"


def test_an_arm64_function_that_runs_past_2_64_has_no_end(ef):
    top = 0xFFFFFFFF00000000  # the highest base the image-base check accepts
    image = bytearray(0x6000)
    image[0x5000:0x5008] = struct.pack("<II", 0xFFFFFFF0, (0x100 // 4) << 2 | 1)  # packed: 0x100 bytes long
    sections = [(".text", 0x1000, 0x1000, TEXT), (".pdata", 0x5000, 0x8, RDATA)]
    path = ef.file("top_arm64.exe", pe_file(image, sections, machine=0xAA64, base=top, directories={3: (0x5000, 8)}))
    (row,) = ef.ok("list_runtime_functions", path=path)["data"]["runtime_functions"]["items"]
    assert row["begin"] == hex(top + 0xFFFFFFF0) and row["end"] is None and row["size"] == 0x100
    assert "past the end of the address space" in row["error"]
    parsed = ef.ok("parse_unwind_info", path=path, address=hex(top + 0x5000))["data"]
    assert parsed["matched"] == "pdata_entry" and parsed["runtime_function"]["end"] is None


def test_fde_and_exidx_limits_are_reported_as_truncation(ef, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_ENTRIES", 1)
    dwarf = ef.ok("scan", path=ef.file("cxx.elf", elf_x64(ef)))
    assert dwarf["meta"]["truncated"] is True
    assert "only the first 1 of 3 FDEs were decoded" in dwarf["warnings"]
    ehabi = ef.ok("scan", path=ef.file("arm.elf", elf_arm(ef)))
    assert ehabi["meta"]["truncated"] is True
    assert "only the first 1 of 4 .ARM.exidx entries were decoded" in ehabi["warnings"]


def test_only_the_requested_page_is_rendered(ef, monkeypatch):
    rendered = {"regions": 0, "rows": 0}
    region_json, row_json = adapter._region_json, adapter._row_json

    def count_region(core, region):
        rendered["regions"] += 1
        return region_json(core, region)

    def count_row(image, scan, row):
        rendered["rows"] += 1
        return row_json(image, scan, row)

    monkeypatch.setattr(adapter, "_region_json", count_region)
    monkeypatch.setattr(adapter, "_row_json", count_row)
    path = ef.file("fh4.exe", fh4_pe())
    regions = ef.ok("scan", path=path, limit=1)["data"]["regions"]
    assert regions["total"] == 4 and regions["returned"] == 1 and rendered["regions"] == 1
    second = ef.ok("scan", path=path, offset=1, limit=1)["data"]["regions"]
    assert second["items"][0] != regions["items"][0] and rendered["regions"] == 2
    rows = ef.ok("list_runtime_functions", path=path, limit=1)["data"]["runtime_functions"]
    assert rows["total"] == 2 and rows["returned"] == 1 and rendered["rows"] == 1


class _StopContext:
    """A stand-in context for the DWARF collector: a stop callback and a deadline that can be passed on demand."""

    def __init__(self, *, stop, expired):
        self.stop, self.expired = stop, expired
        self.stop_calls = 0

    def should_stop(self):
        self.stop_calls += 1
        return self.stop

    def check(self):
        from bn_orchestrator.errors import DeadlineExceededError

        if self.expired:
            raise DeadlineExceededError("exception-flow.scan timed out")

    def mark_truncated(self, reason=None):
        pass


def test_the_eh_frame_scans_stop_at_the_deadline(ef, monkeypatch):
    from bn_orchestrator.errors import DeadlineExceededError

    core, _ctx = images(ef)
    image = adapter._ElfImage(core, elf_x64(ef), "cxx.elf")
    stopping = _StopContext(stop=True, expired=True)
    with pytest.raises(DeadlineExceededError):
        adapter._collect_eh_frame(core, image, stopping, adapter._Recovery(), False, set())
    assert stopping.stop_calls >= 1  # the core's own record scan is told to stop
    parsed = []
    monkeypatch.setattr(core.eh_frame, "parse_fde", lambda *a, **k: parsed.append(a))
    with pytest.raises(DeadlineExceededError):
        adapter._collect_eh_frame(core, image, _StopContext(stop=False, expired=True), adapter._Recovery(), False, set())
    assert parsed == []  # the .eh_frame_hdr table loop checks the deadline before parsing listed FDEs


def test_a_mapped_image_larger_than_the_file_limit_is_refused(ef, plugin_registry):
    whole = fh4_pe()
    limit = 64 * 1024
    assert len(whole) < limit < 0x27000  # the file fits the limit; the image its sections map does not
    small = plugin_registry("exception-flow", max_file_bytes=limit)
    result = small.dispatch("exception-flow.scan", {"path": ef.file("fh4.exe", whole)})
    assert result["ok"] is False and result["error"]["code"] == "limit_exceeded", result["error"]
    assert "BN_ORCH_MAX_FILE_BYTES" in result["error"]["message"]
