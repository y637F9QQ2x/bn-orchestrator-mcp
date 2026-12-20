"""rpc-interface-inventory adapter tests (need an rpc-interface-inventory checkout: BN_EXTENSIONS_PATH or
the suite directory).

Every input is synthetic and built here: small PE32+ (x64) images that carry one or more
``RPC_SERVER_INTERFACE`` structures laid out as MIDL and the Windows loader place them (the dispatch table,
``MIDL_SERVER_INFO``, stub descriptor, format strings and a server-routine array), plus an optional loose
NDR64 GUID marker. No Windows DLL is redistributable, so the tests synthesize their own PE files.

The registry is built from this adapter's own tools (not ``Registry.discover``), so these tests do not
depend on which other adapters exist; ``tests/test_manifest.py`` checks discovery and the manifest.
"""

from __future__ import annotations

import json
import os
import struct
from dataclasses import dataclass
from typing import List, Optional, Tuple

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import rpc_interface_inventory as rii
from bn_orchestrator.adapters.base import StrictValidator
from bn_orchestrator.config import Config
from bn_orchestrator.manifest import load_fragments
from bn_orchestrator.registry import Registry
from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REQUIRE_PLUGINS, TINY_PE

NDR32_GUID = "8a885d04-1ceb-11c9-9fe8-08002b104860"
NDR64_GUID = "71710533-beba-4937-8319-b5dbef9ccc36"
UUID_A = "11111111-2222-3333-4444-555566667777"
UUID_B = "aabbccdd-eeff-0011-2233-445566778899"
_FILE_ALIGN = 0x200
_SECTION_ALIGN = 0x1000


def _guid_bytes(text: str) -> bytes:
    raw = bytes.fromhex(text.replace("-", ""))
    return raw[0:4][::-1] + raw[4:6][::-1] + raw[6:8][::-1] + raw[8:16]


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


@dataclass
class Spec:
    """One interface to place in the synthetic file."""

    uuid: str = UUID_A
    version: Tuple[int, int] = (1, 0)
    flags: int = 0x04000000
    opnum_count: int = 3
    with_interpreter: bool = True
    with_handlers: bool = True
    with_type_format: bool = True


class _PeBuilder:
    """Minimal PE32+ (x64) builder that lays out RPC_SERVER_INTERFACE chains, trimmed from the plugin's own
    test builder. Total ``.text`` stays well under one page so every .rdata RVA is stable."""

    def __init__(self) -> None:
        self.ptr = 8
        self.image_base = 0x180000000
        self.text = bytearray()
        self.rdata = bytearray()
        self.text_rva = 0x1000

    @property
    def rdata_rva(self) -> int:
        return max(0x2000, _align(self.text_rva + len(self.text), _SECTION_ALIGN))

    def add_text(self, data: bytes, align: int = 16) -> int:
        while len(self.text) % align:
            self.text.append(0x90)
        rva = self.text_rva + len(self.text)
        self.text += data
        return rva

    def add_rdata(self, data: bytes, align: int = 8) -> int:
        while len(self.rdata) % align:
            self.rdata.append(0)
        rva = self.rdata_rva + len(self.rdata)
        self.rdata += data
        return rva

    def ptr_bytes(self, rva: Optional[int]) -> bytes:
        return struct.pack("<Q", 0 if rva is None else self.image_base + rva)

    def _handler_array(self, count: int) -> Tuple[int, List[int]]:
        rvas = [self.add_text(b"\xcc\xc3" + bytes(14)) for _ in range(count)]
        blob = b"".join(self.ptr_bytes(rva) for rva in rvas)
        return self.add_rdata(blob, align=self.ptr), rvas

    def _stub_desc(self, type_format_rva: Optional[int]) -> int:
        pointers = [0] * 9
        if type_format_rva is not None:
            pointers[8] = type_format_rva
        return self.add_rdata(b"".join(self.ptr_bytes(rva or None) for rva in pointers), align=self.ptr)

    def _server_info(self, spec: Spec) -> dict:
        handler_array_rva: Optional[int] = None
        handlers: List[int] = []
        if spec.with_handlers and spec.opnum_count > 0:
            handler_array_rva, handlers = self._handler_array(spec.opnum_count)
        proc_rva = self.add_rdata(bytes([0x00, 0x48] + list(range(20))), align=2)
        type_rva = self.add_rdata(bytes([0x00, 0x01] + list(range(16))), align=2) if spec.with_type_format else None
        stub_rva = self._stub_desc(type_rva)
        slots = [stub_rva, handler_array_rva, proc_rva, None, None, None, None, None]
        blob = bytearray()
        for index, slot in enumerate(slots):
            blob += struct.pack("<Q", spec.opnum_count) if index == 6 else self.ptr_bytes(slot)
        info_rva = self.add_rdata(bytes(blob), align=self.ptr)
        return {"info_rva": info_rva, "proc_rva": proc_rva, "type_rva": type_rva,
                "server_dispatch_rva": handler_array_rva, "handlers": handlers}

    def _dispatch_table(self, count: int) -> int:
        thunk_rva = self.add_text(b"\xcc\xc3")
        array_rva = self.add_rdata(self.ptr_bytes(thunk_rva), align=self.ptr)
        blob = struct.pack("<I", count) + b"\x00\x00\x00\x00" + self.ptr_bytes(array_rva) + self.ptr_bytes(None)
        return self.add_rdata(bytes(blob), align=self.ptr)

    def add_interface(self, spec: Spec) -> None:
        dispatch_rva = self._dispatch_table(spec.opnum_count)
        interp_rva: Optional[int] = None
        if spec.with_interpreter:
            interp_rva = self._server_info(spec)["info_rva"]
        length = 0x60
        out = bytearray(length)
        struct.pack_into("<I", out, 0, length)
        out[4:20] = _guid_bytes(spec.uuid)
        struct.pack_into("<HH", out, 20, spec.version[0], spec.version[1])
        out[24:40] = _guid_bytes(NDR32_GUID)
        struct.pack_into("<HH", out, 40, 2, 0)
        out[48:56] = self.ptr_bytes(dispatch_rva)
        out[80:88] = self.ptr_bytes(interp_rva)
        struct.pack_into("<I", out, 88, spec.flags)
        self.add_rdata(bytes(out), align=16)

    def add_ndr64_marker(self) -> int:
        return self.add_rdata(_guid_bytes(NDR64_GUID), align=8)

    def build(self) -> bytes:
        pe_offset, opt_size = 0x80, 240
        section_table = pe_offset + 24 + opt_size
        sections = [(".text", self.text_rva, len(self.text), self.text, 0x60000020),
                    (".rdata", self.rdata_rva, len(self.rdata), self.rdata, 0x40000040)]
        size_of_headers = _align(section_table + len(sections) * 40, _FILE_ALIGN)
        raw_ptr = size_of_headers
        placed = []
        for name, rva, vsize, content, chars in sections:
            raw_size = _align(len(content), _FILE_ALIGN)
            placed.append((name, rva, vsize or 1, raw_size, raw_ptr, content, chars))
            raw_ptr += raw_size
        out = bytearray(raw_ptr)
        out[0:2] = b"MZ"
        struct.pack_into("<I", out, 0x3C, pe_offset)
        out[pe_offset:pe_offset + 4] = b"PE\x00\x00"
        struct.pack_into("<HHIIIHH", out, pe_offset + 4, 0x8664, len(sections), 0, 0, 0, opt_size, 0x2022)
        optional = pe_offset + 24
        struct.pack_into("<H", out, optional, 0x20B)
        struct.pack_into("<I", out, optional + 16, self.text_rva)
        struct.pack_into("<Q", out, optional + 24, self.image_base)
        struct.pack_into("<I", out, optional + 32, _SECTION_ALIGN)
        struct.pack_into("<I", out, optional + 36, _FILE_ALIGN)
        struct.pack_into("<I", out, optional + 56, _align(self.rdata_rva + max(len(self.rdata), 1), _SECTION_ALIGN))
        struct.pack_into("<I", out, optional + 60, size_of_headers)
        struct.pack_into("<I", out, optional + 108, 16)
        for index, (name, rva, vsize, raw_size, rptr, content, chars) in enumerate(placed):
            entry = section_table + index * 40
            raw_name = name.encode("latin-1")[:8].ljust(8, b"\x00")
            struct.pack_into("<8sIIIIIIHHI", out, entry, raw_name, vsize, rva, raw_size, rptr, 0, 0, 0, 0, chars)
            out[rptr:rptr + len(content)] = content
        return bytes(out)


def build_pe(specs: List[Spec], *, ndr64: bool = False) -> bytes:
    builder = _PeBuilder()
    if ndr64:
        builder.add_ndr64_marker()
    for spec in specs:
        builder.add_interface(spec)
    return builder.build()


def damaged_pe() -> bytes:
    """A DOS header and a PE signature, but the optional header runs off the file: a malformed PE image."""
    data = bytearray(0x58)
    data[0:2] = b"MZ"
    data[0x3C:0x40] = (0x40).to_bytes(4, "little")  # e_lfanew
    data[0x40:0x44] = b"PE\x00\x00"
    return bytes(data)


# ---------------------------------------------------------------------------
# fixtures and helpers
# ---------------------------------------------------------------------------

@pytest.fixture
def rii_registry(tmp_path):
    """A registry of this adapter's tools whose plugin roots hold the plugin (skips without it; fails on CI)."""

    def build() -> Registry:
        if plugins.PluginManager(PLUGIN_ROOTS).package_dir(rii.PLUGIN_ID) is None:
            message = "plugin checkout not found: rpc-interface-inventory (set BN_EXTENSIONS_PATH)"
            if REQUIRE_PLUGINS:
                pytest.fail(message)
            pytest.skip(message)
        config = Config(extension_paths=PLUGIN_ROOTS, allowed_roots=(FIXTURES_DIR, str(tmp_path)),
                        include_timing=False)
        plugins.configure(config.extension_paths)
        return Registry(rii.TOOLS, config)

    return build


@pytest.fixture
def reg(rii_registry):
    return rii_registry()


def write(tmp_path, name: str, content: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(content)
    return str(path)


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def code_of(result) -> str:
    assert result["ok"] is False, result["data"]
    return result["error"]["code"]


def by_uuid(data, uuid: str) -> dict:
    return next(item for item in data["interfaces"]["items"] if item["interface_uuid"] == uuid)


# ---------------------------------------------------------------------------
# tool specification and manifest
# ---------------------------------------------------------------------------

def test_tool_spec_is_valid():
    assert [spec.name for spec in rii.TOOLS] == ["rpc-interface-inventory.scan"]
    spec = rii.TOOLS[0]
    assert spec.requirement == "raw_bytes"
    assert spec.bn_sources == ()
    assert len(spec.name) <= 63
    StrictValidator.check_schema(spec.input_schema)
    StrictValidator.check_schema(spec.data_schema)
    assert spec.data_schema["type"] == "object" and spec.data_schema["required"]
    assert spec.input_schema["additionalProperties"] is False
    assert "path" in spec.input_schema["required"]


def test_manifest_fragment_matches_the_tools():
    fragment = next(item for item in load_fragments() if item["plugin_id"] == "rpc-interface-inventory")
    assert fragment["package"] == "rpc_interface_inventory"
    assert fragment["source"] == {"repo": "y637F9QQ2x/rpc-interface-inventory", "ref": "main"}
    assert "local-only, unpublished" in fragment["note"]
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in rii.TOOLS}
    path = os.path.join(os.path.dirname(rii.__file__), "..", "manifest", "rpc-interface-inventory.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw and json.loads(raw.decode("utf-8")) == fragment


def test_missing_plugin_still_lists_the_tool(tmp_path):
    registry = Registry(rii.TOOLS, Config(allowed_roots=(FIXTURES_DIR, str(tmp_path)), include_timing=False))
    assert registry.get("rpc-interface-inventory.scan") is not None
    result = registry.dispatch("rpc-interface-inventory.scan", {"path": TINY_PE})
    assert code_of(result) == "plugin_unavailable"


# ---------------------------------------------------------------------------
# scan
# ---------------------------------------------------------------------------

def test_scan_lists_interfaces(reg, tmp_path):
    content = build_pe([Spec(uuid=UUID_A), Spec(uuid=UUID_B, with_interpreter=False)], ndr64=True)
    data = ok(reg.dispatch("rpc-interface-inventory.scan", {"path": write(tmp_path, "rpc.dll", content)}))
    assert data["arch"] == "x64" and data["pointer_size"] == 8
    assert data["image_base"] == "0x180000000"
    assert data["ndr32_guid"] == NDR32_GUID and data["ndr64_guid"] == NDR64_GUID
    assert data["ndr64_present"] is True and data["ndr64_occurrences"] >= 1
    assert data["ndr32_occurrences"] == 2 and data["ndr32_occurrences_at_least"] is False
    assert data["interface_count"] == 2 and data["interfaces"]["total"] == 2

    full = by_uuid(data, UUID_A)
    assert full["interface_version"] == "1.0"
    assert full["transfer_syntax_uuid"] == NDR32_GUID and full["transfer_syntax_version"] == "2.0"
    assert full["opnum_count"] == 3 and full["opnum_count_at_least"] is False
    assert full["handler_count"] == 3 and len(full["handler_rvas"]) == 3
    assert full["handler_rvas_at_least"] is False
    assert full["interpreter_info_rva"] is not None and full["type_format_string_rva"] is not None
    assert full["flags"] == "0x4000000" and full["section"] == ".rdata"
    assert full["notes"] == []

    bare = by_uuid(data, UUID_B)
    assert bare["interpreter_info_rva"] is None and bare["handler_count"] == 0
    assert any("interpreter" in note for note in bare["notes"])
    assert reg.dispatch("rpc-interface-inventory.scan",
                        {"path": write(tmp_path, "x.dll", content)})["meta"]["truncated"] is False


def test_scan_pages_interfaces(reg, tmp_path):
    content = build_pe([Spec(uuid=UUID_A), Spec(uuid=UUID_B, with_interpreter=False)])
    path = write(tmp_path, "rpc.dll", content)
    result = reg.dispatch("rpc-interface-inventory.scan", {"path": path, "limit": 1})
    page = result["data"]["interfaces"]
    assert page["returned"] == 1 and page["total"] == 2 and page["next_offset"] == 1
    assert result["meta"]["truncated"] is True
    second = reg.dispatch("rpc-interface-inventory.scan", {"path": path, "offset": 1, "limit": 1})
    assert second["data"]["interfaces"]["returned"] == 1


def test_scan_without_interfaces_is_an_honest_empty_answer(reg, tmp_path):
    data = ok(reg.dispatch("rpc-interface-inventory.scan", {"path": TINY_PE}))
    assert data["interface_count"] == 0 and data["interfaces"]["items"] == []
    assert data["ndr64_present"] is False


def test_scan_caps_handler_rvas(reg, tmp_path, monkeypatch):
    monkeypatch.setattr(rii, "MAX_HANDLER_RVAS", 2)
    content = build_pe([Spec(uuid=UUID_A, opnum_count=3)])
    result = reg.dispatch("rpc-interface-inventory.scan", {"path": write(tmp_path, "rpc.dll", content)})
    data = ok(result)
    full = by_uuid(data, UUID_A)
    assert full["handler_count"] == 3 and len(full["handler_rvas"]) == 2
    assert full["handler_rvas_at_least"] is True
    assert any("handler RVAs" in warning for warning in result["warnings"])
    assert result["meta"]["truncated"] is True


def test_scan_refuses_other_formats(reg, tmp_path):
    for name, content in (("x.elf", b"\x7fELF" + bytes(60)), ("dos.exe", b"MZ" + bytes(62))):
        result = reg.dispatch("rpc-interface-inventory.scan", {"path": write(tmp_path, name, content)})
        assert code_of(result) == "unsupported_binary", name


def test_scan_reports_a_damaged_pe(reg, tmp_path):
    result = reg.dispatch("rpc-interface-inventory.scan", {"path": write(tmp_path, "damaged.exe", damaged_pe())})
    assert code_of(result) == "analysis_failed"
    assert "RPC interface inventory could not be built" in result["error"]["message"]
