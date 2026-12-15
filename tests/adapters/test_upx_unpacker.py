"""upx-unpacker adapter tests (need an upx-unpacker checkout: see the plugin_registry fixture).

The fixtures are built here: a small PE image and a UPX-style packed copy of it in the container layout
the plugin's core documents (PackHeader in front of UPX1, payload = image + compressed import table +
original headers), compressed with DEFLATE (UPX method 15) through the standard library.  Real UPX output
is used when the plugin checkout carries its corpus, and system binaries only behind BN_ORCH_REAL_BINARIES.
"""

from __future__ import annotations

import hashlib
import json
import lzma
import os
import random
import struct
import time
import zlib
from types import SimpleNamespace

import pytest
from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REQUIRE_PLUGINS
from fixtures.builders import build_elf_header, build_macho_header
from realbin import requires_real_binaries, system_binaries

from bn_orchestrator import plugins
from bn_orchestrator.adapters import upx_unpacker as adapter
from bn_orchestrator.adapters.base import StrictValidator, ToolSpec
from bn_orchestrator.builtin import builtin_tools
from bn_orchestrator.config import Config
from bn_orchestrator.manifest import validate_fragment
from bn_orchestrator.registry import Registry

IDENTIFY = "upx-unpacker.identify_packer"
UNPACK = "upx-unpacker.unpack"

FA = 0x200
SA = 0x1000
CODE = 0x60000020
DATA = 0xC0000040
RDATA = 0x40000040
IMPORTS = (("KERNEL32.dll", ("GetProcAddress", "LoadLibraryA", 17)), ("USER32.dll", ("MessageBoxA",)))


@pytest.fixture
def plugin_registry(tmp_path):
    """Like the conftest fixture, but with only this adapter's tools (and the built-ins) registered.

    Discovering every adapter would make these tests depend on the state of unrelated adapters; the
    registry, validation, loading and envelope finalization are exactly the server's.
    """

    def build(*plugin_ids: str, **overrides) -> Registry:
        manager = plugins.PluginManager(PLUGIN_ROOTS)
        missing = [plugin_id for plugin_id in plugin_ids if manager.package_dir(plugin_id) is None]
        if missing:
            message = f"plugin checkout not found: {', '.join(missing)} (set BN_EXTENSIONS_PATH)"
            if REQUIRE_PLUGINS:
                pytest.fail(message)
            pytest.skip(message)
        settings = dict(extension_paths=PLUGIN_ROOTS, allowed_roots=(FIXTURES_DIR, str(tmp_path)), include_timing=False)
        settings.update(overrides)
        config = Config(**settings)
        plugins.configure(config.extension_paths)
        return Registry(builtin_tools() + list(adapter.TOOLS), config)

    return build


@pytest.fixture
def registry(config):
    """This adapter's tools without any plugin root: every call must answer plugin_unavailable."""
    return Registry(builtin_tools() + list(adapter.TOOLS), config)


def align(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


# ---------------------------------------------------------------------------
# fixture builders
# ---------------------------------------------------------------------------

def _import_blob(imports, base: int, is64: bool):
    """A regular import directory at RVA ``base``: (blob, descriptor size, [(dll, names, iat rva)])."""
    thunk = 8 if is64 else 4
    flag = 1 << 63 if is64 else 1 << 31
    cursor = 20 * (len(imports) + 1)
    ilt, iat = [], []
    for _, names in imports:
        ilt.append(cursor)
        cursor += thunk * (len(names) + 1)
    for _, names in imports:
        iat.append(cursor)
        cursor += thunk * (len(names) + 1)
    hints = []
    for _, names in imports:
        offsets = []
        for name in names:
            if isinstance(name, int):
                offsets.append(None)
            else:
                offsets.append(cursor)
                cursor += align(2 + len(name) + 1, 2)
        hints.append(offsets)
    dll_offsets = []
    for dll, _ in imports:
        dll_offsets.append(cursor)
        cursor += len(dll) + 1
    blob = bytearray(align(cursor, 16))
    info = []
    for index, (dll, names) in enumerate(imports):
        values = []
        rendered = []
        for name, off in zip(names, hints[index]):
            if isinstance(name, int):
                values.append(flag | name)
                rendered.append(f"#{name}")
            else:
                blob[off + 2 : off + 2 + len(name)] = name.encode()
                values.append(base + off)
                rendered.append(name)
        values.append(0)
        table = b"".join(value.to_bytes(thunk, "little") for value in values)
        blob[ilt[index] : ilt[index] + len(table)] = table
        blob[iat[index] : iat[index] + len(table)] = table
        blob[dll_offsets[index] : dll_offsets[index] + len(dll)] = dll.encode()
        struct.pack_into("<IIIII", blob, 20 * index, base + ilt[index], 0, 0, base + dll_offsets[index], base + iat[index])
        info.append((dll, rendered, base + iat[index]))
    return bytes(blob), 20 * (len(imports) + 1), info


def build_original_pe(is64: bool = True, *, imports=IMPORTS, bss: int = 0x800):
    """A valid PE with .text, .rdata, .data (+ .idata); returns (bytes, entry rva, image base, imports info)."""
    rng = random.Random(7)
    text = bytes(rng.choice(b"\x55\x8b\xec\x83\xc4\x90\x33\xc0\xc3\x89\x45\x08\x6a\x00") for _ in range(3000))
    rdata = b"Hello from the original image\x00" * 20
    data = b"configuration=" + bytes(range(256)) * 2
    sections = [(".text", text, CODE, len(text)), (".rdata", rdata, RDATA, len(rdata)), (".data", data, DATA, len(data) + bss)]
    image_base = 0x140000000 if is64 else 0x400000
    layout = []
    rva = SA
    for name, content, chars, vsize in sections:
        layout.append([name, rva, content, vsize, chars])
        rva = align(rva + max(vsize, len(content)), SA)
    import_dir, iat_dir, import_info = (0, 0), (0, 0), []
    if imports:
        blob, desc_size, import_info = _import_blob(imports, rva, is64)
        layout.append([".idata", rva, blob, len(blob), DATA])
        import_dir = (rva, desc_size)
        iat_dir = (min(item[2] for item in import_info), sum((len(item[1]) + 1) * (8 if is64 else 4) for item in import_info))
        rva = align(rva + len(blob), SA)
    opt_size = 240 if is64 else 224
    lfanew = 0x80
    size_of_headers = align(lfanew + 24 + opt_size + 40 * len(layout), FA)
    out = bytearray(size_of_headers)
    out[0:2] = b"MZ"
    struct.pack_into("<I", out, 0x3C, lfanew)
    out[lfanew : lfanew + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", out, lfanew + 4, 0x8664 if is64 else 0x14C, len(layout), 0x5F000000, 0, 0, opt_size,
                     0x0022 if is64 else 0x0102)
    opt = lfanew + 24
    entry = layout[0][1] + 0x40
    struct.pack_into("<HBB", out, opt, 0x20B if is64 else 0x10B, 14, 0)
    struct.pack_into("<IIIII", out, opt + 4, align(len(text), FA), 0, 0, entry, layout[0][1])
    if is64:
        struct.pack_into("<Q", out, opt + 24, image_base)
    else:
        struct.pack_into("<II", out, opt + 24, layout[-1][1], image_base)
    struct.pack_into("<IIHHHHHHI", out, opt + 32, SA, FA, 6, 0, 0, 0, 6, 0, 0)
    struct.pack_into("<IIIHH", out, opt + 56, rva, size_of_headers, 0, 3, 0x8140)
    if is64:
        struct.pack_into("<QQQQII", out, opt + 72, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    else:
        struct.pack_into("<IIIIII", out, opt + 72, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    dirs = opt + (112 if is64 else 96)
    struct.pack_into("<II", out, dirs + 8, *import_dir)
    struct.pack_into("<II", out, dirs + 8 * 12, *iat_dir)
    raw = size_of_headers
    body = bytearray()
    for index, (name, s_rva, content, vsize, chars) in enumerate(layout):
        raw_size = align(len(content), FA)
        struct.pack_into("<8sIIIIIIHHI", out, opt + opt_size + 40 * index, name.encode(), vsize, s_rva, raw_size, raw,
                         0, 0, 0, 0, chars)
        body += content.ljust(raw_size, b"\x00")
        raw += raw_size
    return bytes(out + body), entry, image_base, import_info


def _parse(original: bytes):
    lfanew = struct.unpack_from("<I", original, 0x3C)[0]
    machine, nsec = struct.unpack_from("<HH", original, lfanew + 4)
    opt_size = struct.unpack_from("<H", original, lfanew + 20)[0]
    opt = lfanew + 24
    is64 = struct.unpack_from("<H", original, opt)[0] == 0x20B
    sections = []
    for index in range(nsec):
        name, vsize, va, rsize, rptr = struct.unpack_from("<8sIIII", original, opt + opt_size + 40 * index)
        sections.append((vsize, va, rsize, rptr))
    return {
        "lfanew": lfanew, "machine": machine, "is64": is64, "opt": opt, "opt_size": opt_size, "sections": sections,
        "size_of_image": struct.unpack_from("<I", original, opt + 56)[0],
        "imp": struct.unpack_from("<II", original, opt + (112 if is64 else 96) + 8),
    }


def _upx_import_table(import_info, rvamin: int, dll_refs) -> bytes:
    """The UPX compressed import table (layout documented in upx_unpacker/core/imports.py)."""
    out = bytearray()
    for dll, names, iat in import_info:
        out += struct.pack("<II", dll_refs[dll], iat - rvamin)
        for name in names:
            if name.startswith("#"):
                out += b"\xff" + int(name[1:]).to_bytes(2, "little")
            else:
                out += b"\x01" + name.encode() + b"\x00"
        out += b"\x00"
    return bytes(out + b"\x00\x00\x00\x00")


def pack_upx_pe(original: bytes, import_info, *, wipe_magic: bool = False, overlay: bytes = b"") -> bytes:
    """Pack ``original`` the way UPX lays out a win32/win64 PE (method 15, DEFLATE; no branch filter)."""
    info = _parse(original)
    is64 = info["is64"]
    rvamin = info["sections"][0][1]
    span = info["size_of_image"] - rvamin
    image = bytearray(span)
    for vsize, va, rsize, rptr in info["sections"]:
        image[va - rvamin : va - rvamin + rsize] = original[rptr : rptr + rsize]
    thunk = 8 if is64 else 4
    count = len(import_info)
    cursor = 20 * (count + 1) + 4 * thunk * count
    dll_refs = {}
    for dll, _, _ in import_info:
        dll_refs[dll] = cursor
        cursor += len(dll) + 1
    payload = bytearray(image)
    idata_off = len(payload)
    if import_info:
        payload += _upx_import_table(import_info, rvamin, dll_refs)
    skip = len(payload)
    payload += original[info["lfanew"] : info["lfanew"] + (264 if is64 else 248)]
    payload += original[info["opt"] + info["opt_size"] : info["opt"] + info["opt_size"] + 40 * len(info["sections"])]
    if info["imp"][0]:
        payload += struct.pack("<II", idata_off, 0)
    payload += struct.pack("<I", skip)
    payload = bytes(payload)
    compressor = zlib.compressobj(9, zlib.DEFLATED, -15)
    compressed = compressor.compress(payload) + compressor.flush()
    upx1 = compressed + b"\x60\xbe\x00\x00\x00\x00\x8d\xbe" + b"\xcc" * 56  # a stand-in loader stub
    upx1_va = align(rvamin + span, SA)
    upx2_va = align(upx1_va + len(upx1), SA)
    upx2 = bytearray(align(cursor + 64, 16))
    hint = cursor
    for index, (dll, names, _) in enumerate(import_info):
        ilt = 20 * (count + 1) + 2 * thunk * index
        iat = 20 * (count + 1) + 2 * thunk * count + 2 * thunk * index
        first = names[0]
        if first.startswith("#"):
            value = (1 << (63 if is64 else 31)) | int(first[1:])
        else:
            hint = align(hint, 2)
            upx2[hint + 2 : hint + 2 + len(first)] = first.encode()
            value = upx2_va + hint
            hint += 2 + len(first) + 1
        if hint + 16 > len(upx2):
            upx2 += bytes(hint + 16 - len(upx2))
        upx2[ilt : ilt + thunk] = value.to_bytes(thunk, "little")
        upx2[iat : iat + thunk] = value.to_bytes(thunk, "little")
        struct.pack_into("<IIIII", upx2, 20 * index, upx2_va + ilt, 0, 0, upx2_va + dll_refs[dll], upx2_va + iat)
    for dll, ref in dll_refs.items():
        upx2[ref : ref + len(dll)] = dll.encode()
    lfanew = 0x80
    opt_size = 240 if is64 else 224
    header_size = 0x400
    out = bytearray(header_size)
    out[0:2] = b"MZ"
    struct.pack_into("<I", out, 0x3C, lfanew)
    out[lfanew : lfanew + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", out, lfanew + 4, info["machine"], 3, 0x5F000000, 0, 0, opt_size, 0x0022 if is64 else 0x0102)
    opt = lfanew + 24
    struct.pack_into("<HBB", out, opt, 0x20B if is64 else 0x10B, 14, 0)
    struct.pack_into("<IIIII", out, opt + 4, len(upx1), 0, span, upx1_va + len(compressed), upx1_va)
    if is64:
        struct.pack_into("<Q", out, opt + 24, 0x140000000)
    else:
        struct.pack_into("<II", out, opt + 24, upx2_va, 0x400000)
    struct.pack_into("<IIHHHHHHI", out, opt + 32, SA, FA, 6, 0, 0, 0, 6, 0, 0)
    struct.pack_into("<IIIHH", out, opt + 56, align(upx2_va + len(upx2), SA), header_size, 0, 3, 0x8140)
    dirs = opt + (112 if is64 else 96)
    struct.pack_into("<I", out, dirs - 4, 16)
    if import_info:
        struct.pack_into("<II", out, dirs + 8, upx2_va, 20 * (count + 1))
    table = opt + opt_size
    raw1, raw1_size = header_size, align(len(upx1), FA)
    raw2, raw2_size = raw1 + raw1_size, align(len(upx2), FA)
    struct.pack_into("<8sIIIIIIHHI", out, table, b"UPX0", span, rvamin, 0, raw1, 0, 0, 0, 0, 0xE0000080)
    struct.pack_into("<8sIIIIIIHHI", out, table + 40, b"UPX1", align(len(upx1), SA), upx1_va, raw1_size, raw1, 0, 0, 0, 0, 0xE0000040)
    struct.pack_into("<8sIIIIIIHHI", out, table + 80, b"UPX2", align(len(upx2), SA), upx2_va, raw2_size, raw2, 0, 0, 0, 0, 0xC0000040)
    fields = struct.pack("<IIIII", zlib.adler32(payload), zlib.adler32(compressed), len(payload), len(compressed), len(original))
    header = bytearray((b"\x00\x00\x00\x00" if wipe_magic else b"UPX!") + bytes((13, 36 if is64 else 9, 15, 8)) + fields + bytes(4))
    header[31] = sum(header[4:31]) % 251
    out[raw1 - 32 - 5 : raw1 - 32] = b"4.24\x00"  # the release identifier UPX writes in front of the PackHeader
    out[raw1 - 32 : raw1] = header
    return bytes(out) + upx1.ljust(raw1_size, b"\x00") + bytes(upx2).ljust(raw2_size, b"\x00") + overlay


ORIGINAL64, ENTRY64, BASE64, IMPORTS64 = build_original_pe(True)
PACKED64 = pack_upx_pe(ORIGINAL64, IMPORTS64)
ORIGINAL32, ENTRY32, BASE32, IMPORTS32 = build_original_pe(False)
PACKED32 = pack_upx_pe(ORIGINAL32, IMPORTS32)
PACKHEADER64 = 0x400 - 32


def write(tmp_path, name: str, content: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(content)
    return str(path)


def call(plugin_registry, tmp_path, tool: str, content: bytes, name: str = "sample.exe", **arguments):
    registry = plugin_registry("upx-unpacker")
    return registry.dispatch(tool, dict(arguments, path=write(tmp_path, name, content)))


# ---------------------------------------------------------------------------
# tool specifications and manifest (no plugin needed)
# ---------------------------------------------------------------------------

def test_tool_specs_are_valid():
    assert [spec.name for spec in adapter.TOOLS] == [IDENTIFY, UNPACK]
    for spec in adapter.TOOLS:
        assert isinstance(spec, ToolSpec)
        assert spec.requirement == "raw_bytes" and spec.bn_sources == ()
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert spec.input_schema["required"] == ["path"]
        assert spec.input_schema["additionalProperties"] is False
        assert len(spec.name) <= 40 and len(spec.title) <= 80
        for argument in spec.input_schema["properties"].values():
            assert argument["description"].strip()
    assert adapter.PLUGIN_ID == "upx-unpacker" and adapter.PACKAGE == plugins.KNOWN_PLUGINS["upx-unpacker"]


def test_manifest_fragment_lists_exactly_the_tools():
    path = os.path.join(os.path.dirname(adapter.__file__), "..", "manifest", "upx-unpacker.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    fragment = validate_fragment(json.loads(raw.decode("utf-8")), "upx-unpacker.json")
    assert fragment["package"] == "upx_unpacker" and fragment["source"]["repo"].endswith("/upx-unpacker")
    assert {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]} == {
        (spec.name, spec.requirement, spec.bn_sources) for spec in adapter.TOOLS
    }


def test_unpack_rejects_bad_arguments_before_reading(registry, tiny_pe):
    for arguments in ({"path": tiny_pe, "max_output_mib": 0}, {"path": tiny_pe, "limit": 0}, {"path": tiny_pe, "x": 1}, {}):
        result = registry.dispatch(UNPACK, arguments)
        assert result["ok"] is False and result["error"]["code"] == "invalid_input", arguments


def test_missing_plugin_still_lists_the_tools(registry, tiny_pe):
    for name in (IDENTIFY, UNPACK):
        assert registry.get(name) is not None
        result = registry.dispatch(name, {"path": tiny_pe})
        assert result["error"]["code"] == "plugin_unavailable", name


# ---------------------------------------------------------------------------
# identify_packer
# ---------------------------------------------------------------------------

def test_identify_a_packed_pe(plugin_registry, tmp_path):
    result = call(plugin_registry, tmp_path, IDENTIFY, PACKED64)
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["packed"] is True and data["container"] == "pe"
    assert data["format"] == 36 and data["format_name"] == "win64/pe"
    assert data["method"] == 15 and data["method_name"] == "DEFLATE"
    assert data["release"] == "4.2.4" and data["packheader_version"] == 13
    assert data["confidence"] == 100 and data["magic_intact"] is True and data["big_endian"] is False
    assert data["unpackable"] is True and data["unpack_blocker"] is None
    assert data["summary"].startswith("UPX 4.2.4-packed PE (win64/pe), method DEFLATE, confidence 100%")
    header = data["packheader"]
    assert header["offset"] == PACKHEADER64 and header["checksum_ok"] is True and header["magic_ok"] is True
    assert header["filter_id"] == 0 and header["filter"] is None and header["original_file_size"] == len(ORIGINAL64)
    tokens = [item["token"] for item in data["evidence"]]
    assert tokens == ["section-names:UPX0,UPX1,UPX2", "section-layout", "packheader-magic", "packheader-checksum-ok"]
    assert data["evidence"][0]["description"] == "UPX section names: UPX0, UPX1, UPX2"
    assert data["p_info"] is None and data["first_block"] is None and data["l_info_offset"] is None
    assert data["file"] == {"name": "sample.exe", "size": len(PACKED64), "format": "pe"}
    assert result["warnings"] == [] and result["meta"]["bytes_read"] == len(PACKED64)


def test_identify_a_wiped_magic(plugin_registry, tmp_path):
    result = call(plugin_registry, tmp_path, IDENTIFY, pack_upx_pe(ORIGINAL32, IMPORTS32, wipe_magic=True))
    data = result["data"]
    assert data["packed"] is True and data["magic_intact"] is False and data["format_name"] == "win32/pe"
    assert "packheader-magic-wiped" in [item["token"] for item in data["evidence"]]
    assert any("wiped or modified" in item for item in result["warnings"])


def test_identify_section_names_only_is_a_low_confidence_answer(plugin_registry, tmp_path):
    damaged = bytearray(PACKED64)
    damaged[PACKHEADER64 : PACKHEADER64 + 32] = bytes(32)  # no PackHeader at all; the UPX section layout remains
    result = call(plugin_registry, tmp_path, IDENTIFY, bytes(damaged))
    data = result["data"]
    assert data["packed"] is True and data["confidence"] < 50 and data["packheader"] is None
    assert data["method"] is None and data["method_name"] is None and data["packheader_version"] is None
    assert any("confidence is only" in item for item in result["warnings"])


def test_identify_a_clean_pe_says_not_packed(plugin_registry, tiny_pe):
    result = plugin_registry("upx-unpacker").dispatch(IDENTIFY, {"path": tiny_pe})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["packed"] is False and data["summary"] == "No UPX packing detected."
    assert data["container"] is None and data["confidence"] == 0 and data["evidence"] == []
    assert data["unpackable"] is False and data["unpack_blocker"] == "no UPX structures were found"


@pytest.mark.parametrize(
    "content, name",
    [
        (bytes(random.Random(3).randrange(256) for _ in range(4096)), "garbage.bin"),
        (build_elf_header(), "header-only.elf"),
        (build_macho_header(), "header-only.macho"),
        (b"MZ" + bytes(62), "dos.exe"),
    ],
)
def test_identify_garbage_and_other_formats_say_not_packed(plugin_registry, tmp_path, content, name):
    result = call(plugin_registry, tmp_path, IDENTIFY, content, name)
    assert result["ok"] is True and result["data"]["packed"] is False, name


def test_identify_truncated_packed_pe_is_still_recognised(plugin_registry, tmp_path):
    result = call(plugin_registry, tmp_path, IDENTIFY, PACKED64[:0x500])
    assert result["ok"] is True and result["data"]["packed"] is True
    assert result["data"]["packheader"]["offset"] == PACKHEADER64


def test_identify_a_bare_packheader_in_another_container(plugin_registry, tmp_path):
    """Outside PE/ELF the core scans for a PackHeader; it is reported but cannot be unpacked."""
    header = bytearray(b"UPX!" + bytes((13, 134, 14, 8)) + struct.pack("<IIIII", 1, 2, 300, 200, 300) + bytes(4))
    header[31] = sum(header[4:31]) % 251
    content = build_macho_header() + bytes(64) + bytes(header) + bytes(64)
    data = call(plugin_registry, tmp_path, IDENTIFY, content, "fat.macho")["data"]
    assert data["packed"] is True and data["container"] == "unknown" and data["format_name"] == "macho/fat"
    assert data["unpackable"] is False and "not supported (PE and ELF only)" in data["unpack_blocker"]


def test_empty_file_is_refused(plugin_registry, tmp_path):
    for tool in (IDENTIFY, UNPACK):
        result = call(plugin_registry, tmp_path, tool, b"", "empty.bin")
        assert result["ok"] is False and result["error"]["code"] == "unsupported_binary", tool
        assert "empty" in result["error"]["message"]


# ---------------------------------------------------------------------------
# unpack
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("is64", [True, False])
def test_unpack_a_packed_pe(plugin_registry, tmp_path, is64):
    packed, entry, base = (PACKED64, ENTRY64, BASE64) if is64 else (PACKED32, ENTRY32, BASE32)
    result = call(plugin_registry, tmp_path, UNPACK, packed)
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["complete"] is True and data["status"] == "complete" and data["issues"] == []
    assert data["container"] == "pe" and data["format_name"] == ("win64/pe" if is64 else "win32/pe")
    assert data["method"] == 15 and data["method_name"] == "DEFLATE" and data["release"] == "4.2.4"
    assert data["filter"] == {"id": 0, "name": None, "guessed": False}
    assert data["original_entry_point"] == {"address": hex(base + entry), "rva": hex(entry)}
    assert data["image_base"] == hex(base)
    assert data["sections"][:3] == [".text", ".rdata", ".data"]
    assert data["summary"].startswith(f"Unpacked PE ({data['output']['size']} bytes, method DEFLATE)")
    output = data["output"]
    assert output["format"] == "pe" and output["preview"]["hex"].startswith("4d5a") and len(output["sha256"]) == 64
    assert output["preview"]["size"] == output["size"] and output["preview"]["truncated"] is True
    assert "imports" in data["restored"]
    assert data["import_dlls"] == [
        {"dll": "KERNEL32.dll", "iat_rva": hex(IMPORTS64[0][2] if is64 else IMPORTS32[0][2]), "count": 3},
        {"dll": "USER32.dll", "iat_rva": hex(IMPORTS64[1][2] if is64 else IMPORTS32[1][2]), "count": 1},
    ]
    assert data["imports"]["items"] == [
        {"dll": "KERNEL32.dll", "name": "GetProcAddress", "ordinal": None},
        {"dll": "KERNEL32.dll", "name": "LoadLibraryA", "ordinal": None},
        {"dll": "KERNEL32.dll", "name": None, "ordinal": 17},
        {"dll": "USER32.dll", "name": "MessageBoxA", "ordinal": None},
    ]
    assert data["options"] == {"max_output_mib": 256, "verify_checksums": False}
    assert result["meta"]["truncated"] is False and result["warnings"] == []


def test_unpack_output_is_deterministic_and_the_input_untouched(plugin_registry, tmp_path):
    first = call(plugin_registry, tmp_path, UNPACK, PACKED64, verify_checksums=True)
    second = call(plugin_registry, tmp_path, UNPACK, PACKED64)
    assert first["ok"] is True, first["error"]
    assert first["data"]["output"] == second["data"]["output"]
    assert first["data"]["options"]["verify_checksums"] is True
    assert hashlib.sha256((tmp_path / "sample.exe").read_bytes()).hexdigest() == hashlib.sha256(PACKED64).hexdigest()


def test_unpack_pages_the_imports(plugin_registry, tmp_path):
    result = call(plugin_registry, tmp_path, UNPACK, PACKED64, offset=1, limit=2)
    page = result["data"]["imports"]
    assert page["total"] == 4 and page["returned"] == 2 and page["next_offset"] == 3
    assert [item["name"] for item in page["items"]] == ["LoadLibraryA", None]
    assert result["meta"]["truncated"] is True


def test_unpack_a_pe_without_imports(plugin_registry, tmp_path):
    original, entry, base, info = build_original_pe(True, imports=())
    data = call(plugin_registry, tmp_path, UNPACK, pack_upx_pe(original, info))["data"]
    assert data["complete"] is True and data["import_dlls"] == [] and data["imports"]["total"] == 0
    assert data["original_entry_point"]["rva"] == hex(entry)


def test_unpack_refuses_a_clean_pe(plugin_registry, tiny_pe):
    result = plugin_registry("upx-unpacker").dispatch(UNPACK, {"path": tiny_pe})
    assert result["error"]["code"] == "unsupported_binary"
    assert result["error"]["message"] == "tiny_pe.bin is not UPX-packed: no UPX structures were found in it"


@pytest.mark.parametrize(
    "content, name",
    [
        (bytes(random.Random(5).randrange(256) for _ in range(4096)), "garbage.bin"),
        (build_macho_header(), "header-only.macho"),
        (b"MZ" + bytes(62), "dos.exe"),
        (build_elf_header(), "header-only.elf"),
    ],
)
def test_unpack_refuses_garbage_and_other_formats(plugin_registry, tmp_path, content, name):
    result = call(plugin_registry, tmp_path, UNPACK, content, name)
    assert result["ok"] is False and result["error"]["code"] == "unsupported_binary", name


def test_unpack_a_truncated_packed_pe_fails_cleanly(plugin_registry, tmp_path):
    result = call(plugin_registry, tmp_path, UNPACK, PACKED64[:0x500])
    assert result["ok"] is False and result["error"]["code"] == "analysis_failed", result["error"]
    assert "cannot be unpacked; the packed data is damaged or was tampered with" in result["error"]["message"]


def test_unpack_corrupt_compressed_data_fails_cleanly(plugin_registry, tmp_path):
    damaged = bytearray(PACKED64)
    for index in range(0x400, 0x500):
        damaged[index] ^= 0xA5
    result = call(plugin_registry, tmp_path, UNPACK, bytes(damaged))
    assert result["ok"] is False and result["error"]["code"] == "analysis_failed", result["error"]


def test_unpack_honours_the_input_size_limit(plugin_registry, tmp_path):
    big = pack_upx_pe(ORIGINAL64, IMPORTS64, overlay=bytes(1024 * 1024))
    result = call(plugin_registry, tmp_path, UNPACK, big, max_output_mib=1)
    assert result["error"]["code"] == "limit_exceeded" and "raise max_output_mib" in result["error"]["message"]
    assert result["error"]["details"] == {"size": len(big), "max_bytes": 1024 * 1024}


def test_unpack_honours_the_output_size_limit(plugin_registry, tmp_path):
    original, _, _, info = build_original_pe(True, bss=2 * 1024 * 1024)  # the image is larger than 1 MiB
    packed = pack_upx_pe(original, info)
    assert len(packed) < 1024 * 1024
    result = call(plugin_registry, tmp_path, UNPACK, packed, max_output_mib=1)
    assert result["error"]["code"] == "limit_exceeded", result["error"]
    assert call(plugin_registry, tmp_path, UNPACK, packed)["ok"] is True


def test_the_output_limit_never_exceeds_the_file_size_limit(plugin_registry, tmp_path):
    # the unpacked image is held in memory: a request cannot raise that above the operator's file size limit
    original, _, _, info = build_original_pe(True, bss=2 * 1024 * 1024)
    packed = pack_upx_pe(original, info)
    registry = plugin_registry("upx-unpacker", max_file_bytes=1024 * 1024)
    result = registry.dispatch(UNPACK, {"path": write(tmp_path, "packed.exe", packed), "max_output_mib": 2048})
    assert result["error"]["code"] == "limit_exceeded", result["error"]
    assert any(item.startswith("max_output_mib=2048 asks for 2147483648 bytes") for item in result["warnings"])
    fits = registry.dispatch(UNPACK, {"path": write(tmp_path, "small.exe", PACKED64), "max_output_mib": 2048})
    assert fits["ok"] is True, fits["error"]


def test_unpack_an_entry_point_past_64_bits_is_reported_not_crashed(plugin_registry, tmp_path):
    """A tampered PE32+ header whose image base + entry RVA overflows 64 bits must not become internal_error."""
    original = bytearray(ORIGINAL64)
    lfanew = struct.unpack_from("<I", original, 0x3C)[0]
    struct.pack_into("<Q", original, lfanew + 24 + 24, 0xFFFFFFFFFFFFF000)
    result = call(plugin_registry, tmp_path, UNPACK, pack_upx_pe(bytes(original), IMPORTS64))
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["original_entry_point"] == {"address": None, "rva": hex(ENTRY64)}
    assert data["image_base"] == "0xfffffffffffff000"
    assert any("has no 64-bit address" in item for item in result["warnings"])


def test_hostile_inputs_always_answer_with_an_envelope(plugin_registry, tmp_path):
    """Truncations and random byte corruptions of a packed file: never a crash, never internal_error."""
    registry = plugin_registry("upx-unpacker")
    os.mkdir(tmp_path / "a-directory")
    rng = random.Random(11)
    samples = [PACKED32[:cut] for cut in range(1, len(PACKED32), 311)]
    for _ in range(60):
        damaged = bytearray(PACKED64)
        for _ in range(rng.randrange(1, 9)):
            damaged[rng.randrange(len(damaged))] = rng.randrange(256)
        samples.append(bytes(damaged))
    paths = [write(tmp_path, f"hostile{index}.exe", content) for index, content in enumerate(samples)]
    paths += [str(tmp_path / "missing.exe"), str(tmp_path / "a-directory")]
    for path in paths:
        for tool in (IDENTIFY, UNPACK):
            result = registry.dispatch(tool, {"path": path})
            assert isinstance(result, dict) and result["ok"] in (True, False), (tool, path)
            if not result["ok"]:
                assert result["error"]["code"] in (
                    "unsupported_binary", "analysis_failed", "limit_exceeded", "file_not_found", "invalid_path",
                ), (tool, path, result["error"])


# ---------------------------------------------------------------------------
# defensive branches, reached with a stand-in core
# ---------------------------------------------------------------------------

def stand_in(monkeypatch, unpack):
    """Real core modules, except core.unpack.unpack replaced by ``unpack``."""
    real = {name: plugins.import_core("upx-unpacker", "upx_unpacker", name)
            for name in ("detect", "unpack", "report", "filters", "errors", "imports", "codecs")}
    fake_unpack = SimpleNamespace(UnpackOptions=real["unpack"].UnpackOptions, unpack=unpack)

    def import_core(plugin_id, pkg, module=""):
        return fake_unpack if module == "unpack" else real[module]

    monkeypatch.setattr(plugins, "import_core", import_core)
    return real


def test_core_cancellation_becomes_a_timeout(plugin_registry, tmp_path, monkeypatch):
    registry = plugin_registry("upx-unpacker")
    path = write(tmp_path, "sample.exe", PACKED64)

    def unpack(data, options, *, info, should_cancel):
        while not should_cancel():
            time.sleep(0.01)
        raise real["errors"].CancelledError("unpacking cancelled")

    real = stand_in(monkeypatch, unpack)
    result = registry.dispatch(UNPACK, {"path": path}, deadline=time.monotonic() + 0.3)
    assert result["error"]["code"] == "timeout"


@pytest.mark.parametrize("tool", [IDENTIFY, UNPACK])
def test_detection_honours_the_deadline(plugin_registry, tmp_path, monkeypatch, tool):
    """Both tools pass the call's stop callback to core.detect.detect_upx, so a slow detection times out."""
    registry = plugin_registry("upx-unpacker")
    path = write(tmp_path, "sample.exe", PACKED64)
    real = {name: plugins.import_core("upx-unpacker", "upx_unpacker", name)
            for name in ("detect", "unpack", "report", "filters", "errors", "imports", "codecs")}
    callbacks = []

    def detect_upx(data, *, should_cancel=None):
        callbacks.append(should_cancel)
        if should_cancel is None:  # the core then has nothing to poll and runs to completion
            return None
        while not should_cancel():
            time.sleep(0.01)
        raise real["errors"].CancelledError("detection cancelled")

    fake_detect = SimpleNamespace(detect_upx=detect_upx)

    def import_core(plugin_id, pkg, module=""):
        return fake_detect if module == "detect" else real[module]

    monkeypatch.setattr(plugins, "import_core", import_core)
    result = registry.dispatch(tool, {"path": path}, deadline=time.monotonic() + 0.3)
    assert callbacks and callable(callbacks[0]), tool
    assert result["ok"] is False and result["error"]["code"] == "timeout", (tool, result["error"])


def test_unrequested_cancellation_is_a_defect(plugin_registry, tmp_path, monkeypatch):
    registry = plugin_registry("upx-unpacker")

    def unpack(data, options, *, info, should_cancel):
        raise real["errors"].CancelledError("spurious")

    real = stand_in(monkeypatch, unpack)
    result = registry.dispatch(UNPACK, {"path": write(tmp_path, "sample.exe", PACKED64)})
    assert result["error"]["code"] == "internal_error"


def test_core_unsupported_feature_becomes_unsupported_binary(plugin_registry, tmp_path, monkeypatch):
    registry = plugin_registry("upx-unpacker")

    def unpack(data, options, *, info, should_cancel):
        raise real["errors"].UnsupportedError("compression method CL1B_LE32 is not supported")

    real = stand_in(monkeypatch, unpack)
    result = registry.dispatch(UNPACK, {"path": write(tmp_path, "sample.exe", PACKED64)})
    assert result["error"]["code"] == "unsupported_binary"
    assert "CL1B_LE32 is not supported" in result["error"]["message"]
    assert result["error"]["details"] == {"format_name": "win64/pe", "method": "DEFLATE"}


def test_incomplete_results_are_reported_with_caps(plugin_registry, tmp_path, monkeypatch):
    registry = plugin_registry("upx-unpacker")

    def unpack(data, options, *, info, should_cancel):
        result = real["unpack"].UnpackResult(
            data=b"\x7fELF" + bytes(60), container="elf", info=info, oep=0x401000, method=8, filter_id=0x49,
            sections=[f"s{index}" for index in range(adapter.MAX_SECTIONS + 5)], decompressed_size=64,
            filter_guessed=True,
        )
        for index in range(adapter.MAX_MESSAGES + 1):
            result.add_issue(f"issue {index}")
        result.add_note("a note")
        return result

    real = stand_in(monkeypatch, unpack)
    result = registry.dispatch(UNPACK, {"path": write(tmp_path, "sample.exe", PACKED64)})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["complete"] is False and data["status"].startswith("INCOMPLETE (101 issues)")
    assert data["status"].endswith("filter guessed") and data["filter"]["guessed"] is True
    assert data["filter"]["name"].startswith("0x49") and data["image_base"] is None
    assert data["original_entry_point"] == {"address": "0x401000", "rva": None} and data["output"]["format"] == "elf"
    assert len(data["issues"]) == adapter.MAX_MESSAGES and len(data["sections"]) == adapter.MAX_SECTIONS
    assert data["notes"] == ["a note"] and result["meta"]["truncated"] is True
    warnings = " ".join(result["warnings"])
    assert "differs from the original program" in warnings and "guessed from the code" in warnings
    assert "only the first 100 of 101 issues are listed" in warnings


# ---------------------------------------------------------------------------
# real UPX output from the plugin's corpus (opt-in, as in the plugin: UPX_UNPACKER_CORPUS)
# ---------------------------------------------------------------------------

#: The directory holding the packed corpus files (``<name>.xz``).  The plugin's checkout carries only their
#: manifest: the packed files contain UPX's own loader code (GPL-2.0-or-later with the UPX exception), so they
#: are not distributed, and the plugin's own corpus tests read them from this variable too.
CORPUS_ENV = "UPX_UNPACKER_CORPUS"


def _corpus():
    """(directory of the packed samples or None, the manifest's samples)."""
    manager = plugins.PluginManager(PLUGIN_ROOTS)
    package_dir = manager.package_dir("upx-unpacker")
    if package_dir is None:
        return None, []
    manifest = os.path.join(os.path.dirname(str(package_dir)), "tests", "corpus", "manifest.json")
    try:
        with open(manifest, encoding="utf-8") as handle:
            samples = json.load(handle)["samples"]
    except (OSError, ValueError, KeyError):
        return None, []
    directory = os.environ.get(CORPUS_ENV, "")
    return (directory if directory and os.path.isdir(directory) else None), samples


CORPUS_SAMPLES = ("amd64_exec__5.3.1__nrv2d", "i386_exec__5.3.1__lclp", "w32_dll.dll__3.96__def")


@pytest.mark.parametrize("sample", CORPUS_SAMPLES)
def test_real_upx_corpus_sample(plugin_registry, tmp_path, sample):
    registry = plugin_registry("upx-unpacker")
    corpus, samples = _corpus()
    entry = next((item for item in samples if item["name"] == sample), None)
    if entry is None:
        pytest.skip("the upx-unpacker checkout lists no corpus sample " + sample)
    if corpus is None:
        pytest.skip(f"the packed UPX corpus is not distributed; set {CORPUS_ENV} to a directory holding it")
    with lzma.open(os.path.join(corpus, entry["file"])) as handle:
        packed = handle.read()
    assert hashlib.sha256(packed).hexdigest() == entry["packed_sha256"], f"{entry['file']} is not the recorded sample"
    path = write(tmp_path, sample, packed)
    identified = registry.dispatch(IDENTIFY, {"path": path})["data"]
    assert identified["packed"] is True and identified["confidence"] == 100
    assert identified["container"] == entry["container"] and identified["format_name"] == entry["format"]
    assert identified["release"] == entry["upx"]
    result = registry.dispatch(UNPACK, {"path": path})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["complete"] is True and data["container"] == entry["container"]
    if not entry["normalize"]:  # the output is byte-identical to `upx -d`
        assert data["output"]["sha256"] == entry["expected_sha256"]


# ---------------------------------------------------------------------------
# uncontrolled system binaries (opt-in: BN_ORCH_REAL_BINARIES=1)
# ---------------------------------------------------------------------------

@requires_real_binaries
@pytest.mark.real_binaries
def test_system_binaries_are_not_upx_packed(plugin_registry):
    binaries = system_binaries()
    if not binaries:
        pytest.skip("no system binaries found on this platform")
    roots = tuple(sorted({os.path.dirname(path) for path in binaries}))
    registry = plugin_registry("upx-unpacker", allowed_roots=roots)
    for path in binaries:
        identified = registry.dispatch(IDENTIFY, {"path": path})
        assert identified["ok"] is True, (path, identified["error"])
        assert identified["data"]["packed"] is False, path
        assert identified["meta"]["inputs"][0]["size"] == os.path.getsize(path)
        refused = registry.dispatch(UNPACK, {"path": path})
        assert refused["error"]["code"] in ("unsupported_binary", "limit_exceeded"), path
