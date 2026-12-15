"""pe-triage adapter tests.

They need a pe-triage checkout (``BN_EXTENSIONS_PATH`` or the suite directory around this repository): a missing
checkout skips them locally and fails them on CI (``BN_ORCH_REQUIRE_PLUGINS``).  The registry is built from this
adapter's tools only, so the tests do not depend on which other adapters exist.  Every input is synthetic and built
here (or is the bundled ``tests/fixtures/tiny_pe.bin``); the tests that read real system binaries are gated behind
``BN_ORCH_REAL_BINARIES``.
"""

from __future__ import annotations

import json
import os
import struct
import sys
import threading
import types

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import pe_triage
from bn_orchestrator.adapters.base import RAW_BYTES, CallContext, StrictValidator
from bn_orchestrator.config import Config
from bn_orchestrator.registry import Registry

from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REPO_ROOT, REQUIRE_PLUGINS
from realbin import requires_real_binaries

NOW = 1_700_000_000
TOOL_NAMES = [
    "pe-triage.scan",
    "pe-triage.list_imports",
    "pe-triage.list_exports",
    "pe-triage.list_resources",
    "pe-triage.parse_rich_header",
]


# ---------------------------------------------------------------------------
# synthetic PE builder
# ---------------------------------------------------------------------------

def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


def _rol32(value: int, count: int) -> int:
    count %= 32
    value &= 0xFFFFFFFF
    return ((value << count) | (value >> (32 - count))) & 0xFFFFFFFF


def rich_checksum(prefix: bytes, entries) -> int:
    """The Rich header checksum link.exe writes (an independent implementation for the tests)."""
    checksum = len(prefix)
    for index, value in enumerate(prefix):
        if not 0x3C <= index < 0x40:
            checksum += _rol32(value, index)
    for tool_id, build, count in entries:
        checksum += _rol32((tool_id << 16) | build, count)
    return checksum & 0xFFFFFFFF


RICH_ENTRIES = [(0x0104, 33145, 11), (0x0102, 33145, 1), (0x0001, 0, 42)]  # (product id, build, object count)


def build_pe(sections, *, directories=None, entry_rva=0x1000, rich=None, rich_key_delta=0, header_patches=(),
             section_patches=None, dll=False, timestamp=0):
    """A PE32+ AMD64 image: 0x400 bytes of headers, then the raw data of ``sections`` (name, rva, data, flags).

    ``rich`` (a list of (tool_id, build, count)) adds a Rich header at 0x80 with a correct checksum, made wrong by
    ``rich_key_delta``; ``header_patches`` are (offset, bytes) written into the headers last; ``section_patches``
    maps a section index to the 8 bytes of its PointerToRelocations/PointerToLinenumbers fields.
    """
    directories = directories or {}
    section_patches = section_patches or {}
    rich_size = 16 + 8 * len(rich) + 8 if rich else 0
    e_lfanew = _align(0x80 + rich_size, 8) if rich else 0x40
    headers = bytearray(0x400)
    headers[0:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, e_lfanew)
    raw_offset = 0x400
    table = bytearray()
    raw = bytearray()
    image_end = 0x1000
    for index, (name, rva, data, flags) in enumerate(sections):
        raw_size = _align(len(data), 0x200)
        header = bytearray(struct.pack("<8sIIIIIIHHI", name, max(len(data), 1), rva, raw_size, raw_offset,
                                       0, 0, 0, 0, flags))
        if index in section_patches:
            header[24:32] = section_patches[index]
        table += header
        raw += data + bytes(raw_size - len(data))
        raw_offset += raw_size
        image_end = max(image_end, _align(rva + max(len(data), 1), 0x1000))
    directory_table = bytearray(16 * 8)
    for index, (rva, size) in directories.items():
        struct.pack_into("<II", directory_table, 8 * index, rva, size)
    coff = struct.pack("<HHIIIHH", 0x8664, len(sections), timestamp, 0, 0, 0xF0, 0x0022 | (0x2000 if dll else 0))
    optional = struct.pack(
        "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
        0x20B, 14, 0, 0x200, 0x200, 0, entry_rva, 0x1000, 0x140000000, 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0,
        image_end, 0x400, 0, 3, 0x8160, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
    ) + bytes(directory_table)
    pe_header = b"PE\0\0" + coff + optional + bytes(table)
    headers[e_lfanew:e_lfanew + len(pe_header)] = pe_header
    for offset, patch in header_patches:
        headers[offset:offset + len(patch)] = patch
    if rich:
        key = (rich_checksum(bytes(headers[:0x80]), rich) + rich_key_delta) & 0xFFFFFFFF
        blob = struct.pack("<IIII", 0x536E6144 ^ key, key, key, key)
        for tool_id, build, count in rich:
            blob += struct.pack("<II", ((tool_id << 16) | build) ^ key, count ^ key)
        blob += b"Rich" + struct.pack("<I", key)
        headers[0x80:0x80 + len(blob)] = blob
    return bytes(headers) + bytes(raw)


class Blob:
    """A section's content under construction, addressed by RVA."""

    def __init__(self, base: int) -> None:
        self.base = base
        self.data = bytearray()

    def add(self, payload: bytes, align: int = 4) -> int:
        self.data += bytes((-len(self.data)) % align)
        rva = self.base + len(self.data)
        self.data += payload
        return rva

    def patch(self, rva: int, payload: bytes) -> None:
        self.data[rva - self.base:rva - self.base + len(payload)] = payload


def _imports(blob: Blob):
    """kernel32.dll (two named imports) and ws2_32.dll (ordinal 23); returns the directory (rva, size)."""
    tables = [("kernel32.dll", [("ExitProcess", 0x120), ("Sleep", 0x5A0)]), ("ws2_32.dll", [23])]
    directory = blob.add(bytes(20 * (len(tables) + 1)))
    for index, (dll, functions) in enumerate(tables):
        name_rva = blob.add(dll.encode() + b"\0", 2)
        thunks = []
        for function in functions:
            if isinstance(function, int):
                thunks.append((1 << 63) | function)
            else:
                thunks.append(blob.add(struct.pack("<H", function[1]) + function[0].encode() + b"\0", 2))
        packed = b"".join(struct.pack("<Q", value) for value in thunks + [0])
        lookup = blob.add(packed, 8)
        address = blob.add(packed, 8)
        blob.patch(directory + 20 * index, struct.pack("<IIIII", lookup, 0, 0, name_rva, address))
    return directory, 20 * (len(tables) + 1)


def _exports(blob: Blob):
    """rich.dll exporting Alpha (code at 0x1000) and Beta (forwarded to NTDLL.RtlBeta)."""
    directory = blob.add(bytes(40))
    name = blob.add(b"rich.dll\0", 1)
    alpha = blob.add(b"Alpha\0", 1)
    beta = blob.add(b"Beta\0", 1)
    forwarder = blob.add(b"NTDLL.RtlBeta\0", 1)
    functions = blob.add(struct.pack("<II", 0x1000, forwarder))
    names = blob.add(struct.pack("<II", alpha, beta))
    ordinals = blob.add(struct.pack("<HH", 0, 1))
    end = blob.base + len(blob.data)
    blob.patch(directory, struct.pack("<IIHHIIIIIII", 0, 0x5F000000, 0, 0, name, 1, 2, 2, functions, names, ordinals))
    return directory, end - directory


def _vs_block(key: str, value: bytes = b"", children=(), text: bool = False) -> bytes:
    encoded = (key + "\0").encode("utf-16-le")
    head = 6 + len(encoded)
    body = bytes((-head) % 4) + value
    if children:
        body += bytes((-(head + len(body))) % 4)
        for child in children:
            body += child + bytes((-len(child)) % 4)
    length = head + len(body)
    value_length = len(value) // 2 if text else len(value)
    return struct.pack("<HHH", length, value_length, 1 if text else 0) + encoded + body


def version_info() -> bytes:
    strings = [_vs_block(key, (value + "\0").encode("utf-16-le"), text=True)
               for key, value in (("CompanyName", "Kazuma Matsumoto"), ("FileDescription", "Synthetic test image"))]
    string_file_info = _vs_block("StringFileInfo", children=[_vs_block("040904b0", children=strings)])
    var_file_info = _vs_block("VarFileInfo", children=[_vs_block("Translation", struct.pack("<HH", 0x409, 1200))])
    fixed = struct.pack("<IIIIII", 0xFEEF04BD, 0x10000, (1 << 16) | 2, (3 << 16) | 4, (1 << 16) | 2, (3 << 16) | 4)
    fixed += bytes(52 - len(fixed))
    return _vs_block("VS_VERSION_INFO", fixed, children=[string_file_info, var_file_info])


MANIFEST = (b'<assembly><trustInfo><security><requestedPrivileges><requestedExecutionLevel level="requireAdministrator" '
            b'uiAccess="false"/></requestedPrivileges></security></trustInfo></assembly>')


def _resources(blob: Blob, embedded: bytes):
    """ICON (data outside the file), RCDATA (an embedded PE header), VERSION and MANIFEST; root timestamp set."""
    leaves = [(3, None, 64), (10, embedded, None), (16, version_info(), None), (24, MANIFEST, None)]
    root = blob.add(bytes(16 + 8 * len(leaves)))
    base = root
    blob.patch(root, struct.pack("<IIHHHH", 0, 0x12345678, 0, 0, 0, len(leaves)))
    for index, (kind, payload, size) in enumerate(leaves):
        names = blob.add(struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1) + bytes(8))
        languages = blob.add(struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1) + bytes(8))
        entry = blob.add(bytes(16))
        data_rva = blob.add(payload, 8) if payload is not None else 0x80000  # beyond the image: not in the file
        blob.patch(entry, struct.pack("<IIII", data_rva, len(payload) if payload is not None else size, 1252, 0))
        blob.patch(languages + 16, struct.pack("<II", 1033, entry - base))
        blob.patch(names + 16, struct.pack("<II", 1, 0x80000000 | (languages - base)))
        blob.patch(root + 16 + 8 * index, struct.pack("<II", kind, 0x80000000 | (names - base)))
    return root, blob.base + len(blob.data) - root


TINY_PE_HEADER = build_pe([(b".text", 0x1000, b"\x31\xc0\xc3", 0x60000020)])[:0x200]


def build_rich_pe(rich_key_delta: int = 0) -> bytes:
    """A DLL with a Rich header, imports (one by ordinal), exports (one forwarded) and four resources."""
    blob = Blob(0x2000)
    import_dir = _imports(blob)
    export_dir = _exports(blob)
    resource_dir = _resources(blob, TINY_PE_HEADER)
    sections = [(b".text", 0x1000, b"\x31\xc0\xc3", 0x60000020), (b".rdata", 0x2000, bytes(blob.data), 0x40000040)]
    return build_pe(sections, directories={0: export_dir, 1: import_dir, 2: resource_dir}, rich=RICH_ENTRIES,
                    rich_key_delta=rich_key_delta, dll=True)


def build_packed_pe() -> bytes:
    """UPX0/UPX1 sections, a UPX! magic and Go build info, plus markers the plugin no longer decodes or names.

    The UPX! magic is followed by a well-formed UPX pack header, the DOS stub carries MPRESS's text and version and
    a section header carries PECompact's PEC2 marker and build: pe-triage 1.1.1 dropped their decoders and
    signatures for licence reasons, so only the UPX section names and magic and the Go build info are reported.
    """
    record = bytearray(b"UPX!" + bytes([13, 36, 8]) + bytes(24))
    record.append(sum(record[4:31]) % 251)
    go_info = b"\xff Go buildinf:" + bytes([8, 2]) + bytes(16) + bytes([8]) + b"go1.21.5"
    sections = [(b"UPX0", 0x1000, bytes(16), 0xE0000080), (b"UPX1", 0x2000, b"\x31\xc0\xc3" + go_info, 0xE0000040)]
    patches = [(0x2E, b"Win64 .EXE.\r\n"), (0x19A, b"\x003.96\x00" + bytes(record)), (0x1F0, b"v2.19\0")]
    return build_pe(sections, entry_rva=0x2000, header_patches=patches,
                    section_patches={0: b"PEC2" + struct.pack("<I", 20206)})


def damaged_pe() -> bytes:
    """A DOS header and a PE signature, but no optional header: a malformed PE image."""
    data = bytearray(0x58)
    data[0:2] = b"MZ"
    data[0x3C:0x40] = (0x40).to_bytes(4, "little")
    data[0x40:0x44] = b"PE\0\0"
    return bytes(data)


# ---------------------------------------------------------------------------
# fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def pe_registry(tmp_path):
    """``pe_registry(**config_overrides)`` -> a registry holding this adapter's tools, with the real plugin core."""

    def build(**overrides) -> Registry:
        if plugins.PluginManager(PLUGIN_ROOTS).package_dir(pe_triage.PLUGIN_ID) is None:
            message = "plugin checkout not found: pe-triage (set BN_EXTENSIONS_PATH)"
            if REQUIRE_PLUGINS:
                pytest.fail(message)
            pytest.skip(message)
        settings = dict(extension_paths=PLUGIN_ROOTS, allowed_roots=(FIXTURES_DIR, str(tmp_path)),
                        include_timing=False)
        settings.update(overrides)
        config = Config(**settings)
        plugins.configure(config.extension_paths)
        return Registry(pe_triage.TOOLS, config)

    return build


@pytest.fixture
def write(tmp_path):
    def write_file(name: str, content: bytes) -> str:
        path = tmp_path / name
        path.write_bytes(content)
        return str(path)

    return write_file


def core(module: str):
    return plugins.import_core(pe_triage.PLUGIN_ID, pe_triage.PACKAGE, module)


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


# ---------------------------------------------------------------------------
# tool specifications and manifest
# ---------------------------------------------------------------------------

def test_tool_specs_are_valid_and_complete():
    assert [spec.name for spec in pe_triage.TOOLS] == TOOL_NAMES
    for spec in pe_triage.TOOLS:
        assert spec.requirement == RAW_BYTES and spec.bn_sources == ()
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) == set(spec.data_schema["properties"])
        assert spec.input_schema["required"] == ["path"]
        assert spec.input_schema["additionalProperties"] is False
        assert len(spec.name) <= 40 and len(spec.description) < 600
        for argument, schema in spec.input_schema["properties"].items():
            assert schema["description"].strip(), argument
            if schema.get("type") == "string":
                assert "maxLength" in schema, argument


def test_manifest_lists_exactly_the_tools():
    with open(os.path.join(REPO_ROOT, "bn_orchestrator", "manifest", "pe-triage.json"), "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    fragment = json.loads(raw.decode("utf-8"))
    assert fragment["plugin_id"] == "pe-triage" and fragment["package"] == "pe_triage"
    listed = [(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]]
    assert listed == [(spec.name, spec.requirement, spec.bn_sources) for spec in pe_triage.TOOLS]


def test_adapter_caps_match_the_core(pe_registry):
    pe_registry()
    assert pe_triage.MAX_SECTIONS == core("pe_parser").MAX_SECTIONS
    assert pe_triage.MAX_IMPORT_DLLS == 2 * core("pe_parser").MAX_IMPORT_DESCRIPTORS
    assert pe_triage.MAX_TLS_CALLBACKS == core("tls").MAX_TLS_CALLBACKS
    assert pe_triage.MAX_ENTRY_HOPS == core("entry").MAX_HOPS
    assert pe_triage.MAX_REPORTED_RESOURCES == core("report").MAX_REPORTED_RESOURCES
    assert pe_triage.MAX_VERSION_STRINGS == core("resources").MAX_VERSION_STRINGS
    assert pe_triage.MAX_RESOURCE_TIMESTAMPS == core("resources").MAX_TIMESTAMPS
    assert pe_triage.MAX_CERTIFICATES == core("certificate").MAX_CERTIFICATES
    assert pe_triage.MAX_RICH_ENTRIES == core("rich_header").MAX_RICH_ENTRIES
    assert pe_triage.MAX_USER_DATABASE_BYTES == core("userdb").MAX_DATABASE_BYTES


def test_missing_plugin_still_lists_the_tools(tiny_pe, tmp_path):
    registry = Registry(pe_triage.TOOLS, Config(allowed_roots=(FIXTURES_DIR, str(tmp_path)), include_timing=False))
    for name in TOOL_NAMES:
        assert registry.get(name) is not None
        result = registry.dispatch(name, {"path": tiny_pe})
        assert result["ok"] is False and result["error"]["code"] == "plugin_unavailable", name


# ---------------------------------------------------------------------------
# pe-triage.scan
# ---------------------------------------------------------------------------

def test_scan_the_bundled_pe(pe_registry, tiny_pe):
    result = pe_registry().dispatch("pe-triage.scan", {"path": tiny_pe, "now": 0})
    data = ok(result)
    assert data["file"]["name"] == "tiny_pe.bin" and data["file"]["size"] == 1024
    assert data["file"]["sha256"] == "d26e5ab8b0a40fc48b94c2028614e3b31bbd665ab58606664ceb1abf8aea157d"
    assert data["file"]["imphash"] is None
    pe = data["pe"]
    assert pe["machine"] == "x64" and pe["pe32_plus"] is True and pe["dll"] is False
    assert pe["image_base"] == "0x140000000" and pe["entry_point_rva"] == "0x1000" and pe["entry_section"] == ".text"
    assert pe["subsystem"] == "Windows console" and pe["pdb_path"] is None and pe["clr"] is None
    assert pe["checksum"]["stored"] == "0x0" and pe["checksum"]["matches"] is False
    assert "EXECUTABLE_IMAGE" in pe["file_flags"] and "NX_COMPAT" in pe["dll_flags"]
    assert data["sections"] == [{"index": 0, "name": ".text", "virtual_address": "0x1000", "virtual_size": 3,
                                 "raw_offset": 512, "raw_size": 512, "characteristics": "0x60000020",
                                 "flags": "R-X", "entropy": data["sections"][0]["entropy"]}]
    assert "no_imports" in {item["name"] for item in data["anomalies"]["items"]}
    assert data["overlay"] is None and data["rich"] is None and data["tls_callbacks"] == []
    assert data["reference_time"] == 0 and data["entropy_threshold"] == 7.2 and data["user_signatures"] is None
    assert result["meta"]["bytes_read"] == 1024 and result["meta"]["truncated"] is False


def test_scan_a_rich_dll(pe_registry, write):
    path = write("rich.dll", build_rich_pe())
    data = ok(pe_registry().dispatch("pe-triage.scan", {"path": path, "now": NOW}))
    assert data["pe"]["dll"] is True
    assert data["imports"] == {"dlls": 2, "functions": 3, "delay_dlls": 0, "delay_functions": 0}
    assert data["file"]["imphash"] is not None and len(data["file"]["imphash"]) == 32
    assert data["exports"] == {"dll_name": "rich.dll", "count": 2, "forwarded": 1}
    assert data["rich"]["checksum_valid"] is True and data["rich"]["entries"] == 3
    assert {"key": "CompanyName", "value": "Kazuma Matsumoto"} in data["version_info"]
    assert data["manifest_execution_level"] == "requireAdministrator"
    assert data["resources"]["count"] == 4
    assert "PE image" in {item["kind"] for item in data["resources"]["largest"]}
    assert data["reference_time"] == NOW


def test_scan_pages_the_anomalies(pe_registry, tiny_pe):
    result = pe_registry().dispatch("pe-triage.scan", {"path": tiny_pe, "now": 0, "limit": 1})
    page = result["data"]["anomalies"]
    assert page["returned"] == 1 and page["next_offset"] == 1 and page["total"] > 1
    assert result["meta"]["truncated"] is True
    rest = pe_registry().dispatch("pe-triage.scan", {"path": tiny_pe, "now": 0, "offset": 1})["data"]["anomalies"]
    assert rest["returned"] == page["total"] - 1


def test_scan_entropy_threshold_reaches_the_core(pe_registry, tiny_pe):
    registry = pe_registry()
    default = registry.dispatch("pe-triage.scan", {"path": tiny_pe, "now": 0})
    strict = registry.dispatch("pe-triage.scan", {"path": tiny_pe, "now": 0, "entropy_threshold": 0.01})
    assert "high_entropy_section" in {item["name"] for item in strict["data"]["anomalies"]["items"]}
    assert "high_entropy_section" not in {item["name"] for item in default["data"]["anomalies"]["items"]}
    assert strict["data"]["entropy_threshold"] == 0.01 and strict["data"]["score"] > default["data"]["score"]


def test_scan_defaults_the_reference_time_to_now(pe_registry, tiny_pe):
    data = ok(pe_registry().dispatch("pe-triage.scan", {"path": tiny_pe}))
    assert data["reference_time"] > NOW


def test_scan_reports_a_damaged_pe(pe_registry, write):
    result = pe_registry().dispatch("pe-triage.scan", {"path": write("damaged.exe", damaged_pe())})
    assert result["error"]["code"] == "analysis_failed"
    assert "headers cannot be parsed: the file has no optional header" in result["error"]["message"]


def test_scan_with_user_signatures(pe_registry, tiny_pe, write):
    database = {"signatures": [
        {"name": "Kazuma Test Packer", "category": "packer", "confidence": 0.9, "entry": "31 C0 C3"},
        {"name": "", "entry": "90"},
    ]}
    signature_path = write("sigs.json", json.dumps(database).encode())
    result = pe_registry().dispatch("pe-triage.scan", {"path": tiny_pe, "now": 0, "signature_path": signature_path})
    data = ok(result)
    detection = next(item for item in data["detections"] if item["name"] == "Kazuma Test Packer")
    assert detection["category"] == "packer" and detection["confidence"] == 0.9
    assert data["user_signatures"].startswith("1 user signature(s) from sigs.json (1 skipped")
    assert any("1 skipped" in warning for warning in result["warnings"])
    assert result["meta"]["bytes_read"] == 1024 + len(json.dumps(database))
    assert len(result["meta"]["inputs"]) == 2


def test_scan_rejects_a_bad_signature_file(pe_registry, tiny_pe, write):
    registry = pe_registry()
    bad = registry.dispatch("pe-triage.scan", {"path": tiny_pe, "signature_path": write("bad.txt", b"hello")})
    assert bad["error"]["code"] == "invalid_input"
    assert "is not a PEiD or JSON signature database" in bad["error"]["message"]
    big = write("big.txt", b"[x]\nsignature = 90\n" + b" " * (8 * 1024 * 1024))
    result = registry.dispatch("pe-triage.scan", {"path": tiny_pe, "signature_path": big})
    assert result["error"]["code"] == "limit_exceeded" and "at most 8388608 bytes" in result["error"]["message"]
    missing = registry.dispatch("pe-triage.scan", {"path": tiny_pe, "signature_path": tiny_pe + ".missing"})
    assert missing["error"]["code"] == "file_not_found"


def test_scan_refuses_an_oversize_signature_file_before_reading_it(pe_registry, tiny_pe, write, monkeypatch):
    """The 8 MiB signature file cap is checked from the file's size: the file is never read into memory."""
    from bn_orchestrator import loader

    reads = []
    original = loader._read_exact

    def recording_read(handle, size):
        reads.append(size)
        return original(handle, size)

    monkeypatch.setattr(loader, "_read_exact", recording_read)
    size = pe_triage.MAX_USER_DATABASE_BYTES + 1
    big = write("huge_sigs.txt", b"[x]\nsignature = 90\n" + b" " * (size - 19))
    assert os.path.getsize(big) == size
    result = pe_registry().dispatch("pe-triage.scan", {"path": tiny_pe, "signature_path": big})
    assert result["error"]["code"] == "limit_exceeded"
    assert result["error"]["details"] == {"size": size, "max_bytes": pe_triage.MAX_USER_DATABASE_BYTES}
    assert "signature files may hold at most 8388608 bytes" in result["error"]["message"]
    assert size not in reads and reads == [1024]  # only the PE itself was read
    # the server's own file size limit, when lower, is still the one reported
    small = pe_registry(max_file_bytes=4096).dispatch("pe-triage.scan", {"path": tiny_pe, "signature_path": big})
    assert small["error"]["code"] == "limit_exceeded" and "BN_ORCH_MAX_FILE_BYTES" in small["error"]["message"]
    assert small["error"]["details"] == {"size": size, "max_bytes": 4096}


# ---------------------------------------------------------------------------
# wrong, empty and truncated inputs (every tool)
# ---------------------------------------------------------------------------

GARBAGE = {
    "empty.bin": b"",
    "elf.bin": b"\x7fELF" + bytes(60),
    "random.bin": bytes((index * 37 + 11) % 256 for index in range(4096)),
    "dos.exe": b"MZ" + bytes(62),
    "text.txt": b"This is not an executable file.\n",
}


@pytest.mark.parametrize("name", sorted(GARBAGE))
@pytest.mark.parametrize("tool", TOOL_NAMES)
def test_wrong_formats_are_refused(pe_registry, write, tool, name):
    result = pe_registry().dispatch(tool, {"path": write(name, GARBAGE[name])})
    if tool == "pe-triage.parse_rich_header" and name == "dos.exe":
        data = ok(result)  # the Rich header lives in the DOS stub area: a DOS executable is a valid input
        assert data["found"] is False and data["entries"] == []
        return
    assert result["ok"] is False and result["data"] is None
    assert result["error"]["code"] == "unsupported_binary", result["error"]
    assert "this tool supports" in result["error"]["message"]


@pytest.mark.parametrize("tool", TOOL_NAMES)
def test_damaged_pe_is_analysis_failed(pe_registry, write, tool):
    result = pe_registry().dispatch(tool, {"path": write("damaged.exe", damaged_pe())})
    if tool == "pe-triage.parse_rich_header":
        assert ok(result)["found"] is False  # the DOS header is intact; the PE headers do not matter here
        return
    assert result["error"]["code"] == "analysis_failed"
    assert "has a PE signature but its headers cannot be parsed" in result["error"]["message"]


def test_truncated_dos_header_is_analysis_failed_for_the_rich_header(pe_registry, write):
    result = pe_registry().dispatch("pe-triage.parse_rich_header", {"path": write("short.exe", b"MZ" + bytes(20))})
    assert result["error"]["code"] == "analysis_failed"
    assert "DOS header is incomplete" in result["error"]["message"]


@pytest.mark.parametrize("tool", TOOL_NAMES)
def test_truncated_image_is_handled(pe_registry, write, tool):
    """A DLL cut off after its headers: the tables are not backed by file data, which every tool reports."""
    data = build_rich_pe()
    result = pe_registry().dispatch(tool, {"path": write("cut.dll", data[:0x500])})
    payload = ok(result)
    if tool != "pe-triage.parse_rich_header":
        assert "import descriptor 0 at RVA 0x2000 is not backed by file data" in result["warnings"]
    if tool == "pe-triage.scan":
        assert payload["file"]["size"] == 0x500
        names = {item["name"] for item in payload["anomalies"]["items"]}
        assert {"section_beyond_file", "directory_not_in_file", "export_table_malformed"} <= names
    elif tool == "pe-triage.list_imports":
        assert payload["functions"]["total"] == 0
    elif tool == "pe-triage.list_exports":
        assert payload["present"] is True and payload["exports"]["total"] == 0 and payload["problems"]
    elif tool == "pe-triage.list_resources":
        assert payload["count"] == 0 and payload["problems"]
    else:
        assert tool == "pe-triage.parse_rich_header"
        assert payload["found"] is True  # the Rich header sits in the headers, which survived


@pytest.mark.parametrize("cut, warning, anomaly", [
    (0x60, "optional header is cut off by the end of the file", "malformed_structure"),
    (0x100, "data directories are cut off by the end of the file", "malformed_structure"),
    (0x150, "section table is cut off by the end of the file", "no_sections"),
    (0x210, None, "section_beyond_file"),
])
def test_truncated_bundled_pe(pe_registry, tiny_pe, write, cut, warning, anomaly):
    """The core reads what is there and reports the damage: every tool answers, with warnings and anomalies."""
    with open(tiny_pe, "rb") as handle:
        path = write("cut.bin", handle.read()[:cut])
    registry = pe_registry()
    for tool in TOOL_NAMES:
        result = registry.dispatch(tool, {"path": path})
        data = ok(result)
        if tool == "pe-triage.parse_rich_header":
            assert data["found"] is False
        elif warning is not None:
            assert any(item.startswith(warning) for item in result["warnings"]), (tool, result["warnings"])
        if tool == "pe-triage.scan":
            assert anomaly in {item["name"] for item in data["anomalies"]["items"]}
            assert data["file"]["size"] == cut


# ---------------------------------------------------------------------------
# packer evidence: there is no pe-triage.identify_packer tool
# ---------------------------------------------------------------------------

def test_there_is_no_packer_identification_tool(pe_registry, tiny_pe):
    """pe-triage dropped its packer/protector signatures and UPX/MPRESS/PECompact decoders: no tool claims them."""
    registry = pe_registry()
    assert registry.get("pe-triage.identify_packer") is None
    assert all("packer" not in spec.title.lower() for spec in pe_triage.TOOLS)
    result = registry.dispatch("pe-triage.identify_packer", {"path": tiny_pe})
    assert result["ok"] is False and result["error"]["code"] == "unknown_tool"


def test_scan_names_upx_only_by_its_sections_and_magic(pe_registry, write):
    """What remains of packer evidence: UPX's section names and UPX! magic; the other markers are not decoded."""
    data = ok(pe_registry().dispatch("pe-triage.scan", {"path": write("packed.exe", build_packed_pe()), "now": 0}))
    by_name = {item["name"]: item for item in data["detections"]}
    assert by_name["UPX"]["category"] == "packer"
    assert by_name["UPX"]["evidence"] == ["section named UPX0", "section named UPX1", "UPX! magic in the PE headers"]
    assert not any("3.96" in evidence or "NRV" in evidence for evidence in by_name["UPX"]["evidence"])
    assert "Go version go1.21.5 (from the build information)" in by_name["Go"]["evidence"]
    assert not {"MPRESS", "PECompact", "UPX (modified)"} & set(by_name)
    assert "entry_in_writable_section" in {item["name"] for item in data["anomalies"]["items"]}


@pytest.mark.parametrize("section", [b".MPRESS1", b"PEC2TO", b".aspack"])
def test_other_packers_show_only_as_anomalies(pe_registry, write, section):
    """Without built-in signatures a packer's section name names nothing; the packing still shows as anomalies."""
    image = build_pe([(section, 0x1000, b"\x31\xc0\xc3", 0xE0000020)])
    data = ok(pe_registry().dispatch("pe-triage.scan", {"path": write("sections.exe", image), "now": 0}))
    assert not [item for item in data["detections"] if item["category"] in ("packer", "protector")]
    assert "wx_section" in {item["name"] for item in data["anomalies"]["items"]}


def test_scan_with_peid_user_signatures(pe_registry, tiny_pe, write):
    """A user's own PEiD signature file is the way to name other packers (the plugin's signature setting)."""
    signature_path = write("userdb.txt", b"[Kazuma PEiD Packer]\nsignature = 31 C0 C3\nep_only = true\n")
    data = ok(pe_registry().dispatch("pe-triage.scan", {"path": tiny_pe, "now": 0, "signature_path": signature_path}))
    detection = next(item for item in data["detections"] if item["name"] == "Kazuma PEiD Packer")
    assert detection["category"] == "user"
    assert detection["evidence"] == ["entry point matches a user signature from userdb.txt"]
    assert data["user_signatures"] == "1 user signature(s) from userdb.txt"


# ---------------------------------------------------------------------------
# pe-triage.list_imports / list_exports / list_resources / parse_rich_header
# ---------------------------------------------------------------------------

def test_list_imports(pe_registry, write):
    registry = pe_registry()
    path = write("rich.dll", build_rich_pe())
    data = ok(registry.dispatch("pe-triage.list_imports", {"path": path}))
    assert data["dll_count"] == 2 and data["function_count"] == 3 and data["delay_dll_count"] == 0
    assert data["dlls"] == [{"name": "kernel32.dll", "functions": 2, "delay_load": False},
                            {"name": "ws2_32.dll", "functions": 1, "delay_load": False}]
    items = data["functions"]["items"]
    assert items[0] == {"dll": "kernel32.dll", "name": "ExitProcess", "ordinal": None, "hint": 0x120,
                        "resolved_name": None, "delay_load": False}
    assert items[2] == {"dll": "ws2_32.dll", "name": None, "ordinal": 23, "hint": None, "resolved_name": "socket",
                        "delay_load": False}
    expected = core("imphash").compute_imphash([("kernel32.dll", "ExitProcess"), ("kernel32.dll", "Sleep"),
                                                ("ws2_32.dll", 23)])
    assert data["imphash"] == expected
    assert data["dll_filter"] is None


def test_list_imports_filter_and_paging(pe_registry, write):
    registry = pe_registry()
    path = write("rich.dll", build_rich_pe())
    filtered = registry.dispatch("pe-triage.list_imports", {"path": path, "dll": "KERNEL32.DLL", "limit": 1})
    page = filtered["data"]["functions"]
    assert page["total"] == 2 and page["returned"] == 1 and page["next_offset"] == 1
    assert filtered["meta"]["truncated"] is True and filtered["data"]["dll_filter"] == "KERNEL32.DLL"
    absent = registry.dispatch("pe-triage.list_imports", {"path": path, "dll": "user32.dll"})
    assert absent["data"]["functions"]["total"] == 0
    assert "the file imports nothing from user32.dll" in absent["warnings"]


def build_many_imports_pe(count: int) -> bytes:
    """``count`` import descriptors (d00000.dll, ...), each importing one function by name."""
    blob = Blob(0x2000)
    directory = blob.add(bytes(20 * (count + 1)))
    function = blob.add(struct.pack("<H", 1) + b"Func\0", 2)
    for index in range(count):
        name = blob.add(f"d{index:05d}.dll".encode() + b"\0", 2)
        thunks = struct.pack("<QQ", function, 0)
        lookup = blob.add(thunks, 8)
        address = blob.add(thunks, 8)
        blob.patch(directory + 20 * index, struct.pack("<IIIII", lookup, 0, 0, name, address))
    sections = [(b".text", 0x1000, b"\x31\xc0\xc3", 0x60000020), (b".rdata", 0x2000, bytes(blob.data), 0x40000040)]
    return build_pe(sections, directories={1: (directory, 20 * (count + 1))})


def test_list_imports_caps_the_dll_overview(pe_registry, write):
    """The unpaged DLL overview stays inside the response limit; every function stays reachable."""
    count = pe_triage.MAX_LISTED_DLLS + 6
    registry = pe_registry()
    path = write("many.exe", build_many_imports_pe(count))
    result = registry.dispatch("pe-triage.list_imports", {"path": path, "limit": 1})
    data = ok(result)
    assert data["dll_count"] == count and len(data["dlls"]) == pe_triage.MAX_LISTED_DLLS
    assert data["functions"]["total"] == count and result["meta"]["truncated"] is True
    assert any(f"only the first {pe_triage.MAX_LISTED_DLLS} of {count} importing DLL descriptors" in warning
               for warning in result["warnings"])
    last = f"d{count - 1:05d}.dll"
    filtered = ok(registry.dispatch("pe-triage.list_imports", {"path": path, "dll": last}))
    assert [item["dll"] for item in filtered["functions"]["items"]] == [last]


def build_long_import_names_pe(count: int, length: int) -> bytes:
    """``count`` import descriptors whose DLL names are ``length`` characters long, each importing one function."""
    blob = Blob(0x2000)
    directory = blob.add(bytes(20 * (count + 1)))
    function = blob.add(struct.pack("<H", 1) + b"Func\0", 2)
    for index in range(count):
        stem = f"d{index:05d}"
        name = blob.add((stem + "x" * (length - len(stem) - 4) + ".dll").encode() + b"\0", 2)
        thunks = struct.pack("<QQ", function, 0)
        lookup = blob.add(thunks, 8)
        address = blob.add(thunks, 8)
        blob.patch(directory + 20 * index, struct.pack("<IIIII", lookup, 0, 0, name, address))
    sections = [(b".text", 0x1000, b"\x31\xc0\xc3", 0x60000020), (b".rdata", 0x2000, bytes(blob.data), 0x40000040)]
    return build_pe(sections, directories={1: (directory, 20 * (count + 1))})


def test_list_imports_fits_the_dll_overview_to_the_response_limit(pe_registry, write):
    """At the lowest response limit, long DLL names cut the unpaged overview instead of failing every call."""
    count = 600
    path = write("long_names.exe", build_long_import_names_pe(count, 200))
    result = pe_registry(max_response_bytes=64 * 1024).dispatch("pe-triage.list_imports", {"path": path, "limit": 1})
    data = ok(result)
    assert data["dll_count"] == count and 0 < len(data["dlls"]) < count
    assert [item["name"][:6] for item in data["dlls"]] == [f"d{index:05d}" for index in range(len(data["dlls"]))]
    assert result["meta"]["truncated"] is True
    assert any(f"only the first {len(data['dlls'])} of {count} importing DLL descriptors" in warning
               and "response size limit" in warning for warning in result["warnings"])
    assert data["functions"]["total"] == count  # every function stays reachable through paging
    full = ok(pe_registry().dispatch("pe-triage.list_imports", {"path": path, "limit": 1}))
    assert len(full["dlls"]) == count  # the default limit holds them all


def test_scan_fits_the_sections_to_the_response_limit(pe_registry, write):
    """A file declaring many sections cuts the unpaged sections list at a low response limit."""
    count = 600
    sections = [(f"s{index:07d}".encode(), 0x1000 * (index + 1), b"", 0x40000040) for index in range(count)]
    path = write("many_sections.exe", build_pe(sections))
    result = pe_registry(max_response_bytes=64 * 1024).dispatch("pe-triage.scan", {"path": path, "now": 0, "limit": 1})
    data = ok(result)
    assert 0 < len(data["sections"]) < count
    assert [item["index"] for item in data["sections"]] == list(range(len(data["sections"])))
    assert result["meta"]["truncated"] is True
    assert any(f"only the first {len(data['sections'])} of {count} sections" in warning
               and "response size limit" in warning for warning in result["warnings"])
    full = ok(pe_registry().dispatch("pe-triage.scan", {"path": path, "now": 0, "limit": 1}))
    assert len(full["sections"]) == count  # the default limit holds them all


def test_list_imports_of_an_image_without_imports(pe_registry, tiny_pe):
    data = ok(pe_registry().dispatch("pe-triage.list_imports", {"path": tiny_pe}))
    assert data["imphash"] is None and data["dlls"] == [] and data["functions"]["total"] == 0


def test_list_exports(pe_registry, write, tiny_pe):
    registry = pe_registry()
    data = ok(registry.dispatch("pe-triage.list_exports", {"path": write("rich.dll", build_rich_pe())}))
    assert data["present"] is True and data["dll_name"] == "rich.dll" and data["ordinal_base"] == 1
    assert data["timestamp"] == 0x5F000000 and data["number_of_functions"] == 2 and data["forwarded"] == 1
    assert data["exports"]["items"] == [
        {"ordinal": 1, "rva": "0x1000", "name": "Alpha", "forwarder": None},
        {"ordinal": 2, "rva": data["exports"]["items"][1]["rva"], "name": "Beta", "forwarder": "NTDLL.RtlBeta"},
    ]
    assert data["problems"] == []
    none = ok(registry.dispatch("pe-triage.list_exports", {"path": tiny_pe}))
    assert none["present"] is False and none["exports"]["total"] == 0 and none["dll_name"] is None


def test_list_resources(pe_registry, write, tiny_pe):
    registry = pe_registry()
    result = registry.dispatch("pe-triage.list_resources", {"path": write("rich.dll", build_rich_pe())})
    data = ok(result)
    assert data["present"] is True and data["count"] == 4 and data["timestamps"] == [0x12345678]
    assert data["version"]["file_version"] == "1.2.3.4" and data["version"]["product_version"] == "1.2.3.4"
    assert data["version"]["strings"][0] == {"key": "CompanyName", "value": "Kazuma Matsumoto"}
    assert data["manifest"] == {"execution_level": "requireAdministrator", "ui_access": "false"}
    by_type = {item["type"]: item for item in data["resources"]["items"]}
    assert by_type["RCDATA"]["embedded_pe"] is True and by_type["RCDATA"]["size"] == 0x200
    assert by_type["ICON"]["file_offset"] is None and by_type["ICON"]["entropy"] is None
    assert by_type["MANIFEST"]["codepage"] == 1252 and by_type["MANIFEST"]["language"] == 1033
    assert 0 < by_type["VERSION"]["entropy"] < 8 and by_type["VERSION"]["embedded_pe"] is False
    assert any("not backed by file data" in problem for problem in data["problems"])
    paged = registry.dispatch("pe-triage.list_resources", {"path": write("rich.dll", build_rich_pe()), "limit": 1,
                                                           "offset": 3})
    assert paged["data"]["resources"]["returned"] == 1 and paged["meta"]["truncated"] is True
    none = ok(registry.dispatch("pe-triage.list_resources", {"path": tiny_pe}))
    assert none["present"] is False and none["version"]["strings"] == [] and none["manifest"]["execution_level"] is None


def build_shared_resource_pe(count: int, blob_size: int) -> bytes:
    """``count`` RCDATA resources whose data entries all point at the same ``blob_size`` bytes."""
    blob = Blob(0x2000)
    root = blob.add(struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1) + bytes(8))
    names = blob.add(struct.pack("<IIHHHH", 0, 0, 0, 0, 0, count) + bytes(8 * count))
    blob.patch(root + 16, struct.pack("<II", 10, 0x80000000 | (names - blob.base)))
    entries = []
    for index in range(count):
        languages = blob.add(struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1) + bytes(8))
        entries.append(blob.add(bytes(16)))
        blob.patch(languages + 16, struct.pack("<II", 1033, entries[-1] - blob.base))
        blob.patch(names + 16 + 8 * index, struct.pack("<II", index + 1, 0x80000000 | (languages - blob.base)))
    tree_size = blob.base + len(blob.data) - root
    payload = blob.add(bytes(range(256)) * (blob_size // 256), 16)
    for entry in entries:
        blob.patch(entry, struct.pack("<IIII", payload, blob_size, 0, 0))
    sections = [(b".text", 0x1000, b"\x31\xc0\xc3", 0x60000020), (b".rsrc", 0x2000, bytes(blob.data), 0x40000040)]
    return build_pe(sections, directories={2: (root, tree_size)})


def test_list_resources_counts_shared_data_once(pe_registry, write, monkeypatch):
    """Resources sharing one blob cost one pass over it, not one per resource (no entries x size blow-up)."""
    count, size = 300, 0x10000
    image = build_shared_resource_pe(count, size)
    registry = pe_registry()
    entropy = core("entropy")
    hashed = []
    real_histogram = entropy.histogram
    monkeypatch.setattr(entropy, "histogram", lambda data: hashed.append(len(data)) or real_histogram(data))
    result = registry.dispatch("pe-triage.list_resources", {"path": write("shared.dll", image), "limit": 1000})
    data = ok(result)
    assert data["count"] == count and data["resources"]["returned"] == count
    assert {item["entropy"] for item in data["resources"]["items"]} == {8.0}
    assert {item["size"] for item in data["resources"]["items"]} == {size}
    assert sum(hashed) <= len(image)


def test_resource_entropies_match_region_entropy(pe_registry):
    """The shared-pass entropies equal the core's region_entropy, entry by entry (None without file data)."""
    pe_registry()
    entropy = core("entropy")
    data = bytes(range(256)) * 8 + b"\0" * 300 + b"abcabcab" * 40
    entries = [types.SimpleNamespace(offset=offset, size=size)
               for offset, size in ((0, 2048), (100, 900), (2048, 300), (2000, 10_000), (len(data), 4))]
    entries.append(types.SimpleNamespace(offset=None, size=64))
    ctx = CallContext("pe-triage.list_resources", RAW_BYTES, Config())
    values = pe_triage._resource_entropies(ctx, entropy, data, entries)
    expected = [round(entropy.region_entropy(data, item.offset, item.offset + item.size), 3) for item in entries[:4]]
    assert values == expected + [None, None]
    assert pe_triage._resource_entropies(ctx, entropy, data, entries[4:]) == [None, None]


def test_parse_rich_header(pe_registry, write, tiny_pe):
    registry = pe_registry()
    result = registry.dispatch("pe-triage.parse_rich_header", {"path": write("rich.dll", build_rich_pe())})
    data = ok(result)
    assert data["found"] is True and data["checksum_valid"] is True and data["padding_valid"] is True
    assert data["file_offset"] == 0x80 and data["key"] == data["computed_checksum"]
    # numbers only: the plugin bundles no table of product names, tool kinds or Visual Studio releases
    assert data["entries"] == [
        {"tool_id": tool_id, "build": build, "count": count, "comp_id": hex((tool_id << 16) | build)}
        for tool_id, build, count in RICH_ENTRIES
    ]
    assert len(data["richhash"]) == 32 and result["warnings"] == []
    tampered = registry.dispatch("pe-triage.parse_rich_header", {"path": write("t.dll", build_rich_pe(1))})
    assert tampered["data"]["checksum_valid"] is False
    assert any("checksum does not match" in warning for warning in tampered["warnings"])
    absent = registry.dispatch("pe-triage.parse_rich_header", {"path": tiny_pe})
    assert absent["data"]["found"] is False and "has no Rich header" in absent["warnings"][0]


# ---------------------------------------------------------------------------
# defensive branches (stand-in cores)
# ---------------------------------------------------------------------------

def _stand_in(monkeypatch, **replacements):
    """Route ``import_core`` to the real core except for the named modules."""
    real = plugins.import_core

    def fake(plugin_id, pkg, module=""):
        if module in replacements:
            return replacements[module]
        return real(plugin_id, pkg, module)

    monkeypatch.setattr(plugins, "import_core", fake)


def test_scan_progress_honours_cancellation(pe_registry, tiny_pe, monkeypatch):
    registry = pe_registry()
    cancel = threading.Event()

    def triage(data, name, *, progress, **kwargs):
        cancel.set()
        progress("hashing the file")
        raise AssertionError("progress must stop the core once the call is cancelled")

    _stand_in(monkeypatch, report=types.SimpleNamespace(triage=triage))
    result = registry.dispatch("pe-triage.scan", {"path": tiny_pe, "now": 0}, cancel_event=cancel)
    assert result["error"]["code"] == "cancelled"


def test_scan_translates_core_parse_errors(pe_registry, tiny_pe, monkeypatch):
    registry = pe_registry()
    errors = core("errors")

    def triage(data, name, **kwargs):
        raise errors.ParseError("the certificate table is unreadable")

    _stand_in(monkeypatch, report=types.SimpleNamespace(triage=triage))
    result = registry.dispatch("pe-triage.scan", {"path": tiny_pe, "now": 0})
    assert result["error"] == {"code": "analysis_failed",
                               "message": "tiny_pe.bin could not be triaged: the certificate table is unreadable"}


def test_scan_reports_clr_overlay_and_cut_resource_list(pe_registry, tiny_pe, monkeypatch):
    """Fields only real-world images exercise (a .NET header, an overlay, more than 64 resources)."""
    registry = pe_registry()
    real = core("report")

    def triage(data, name, **kwargs):
        report = real.triage(data, name, **kwargs)
        return real.TriageReport(**{**report.__dict__, "dotnet": True, "clr_runtime": "v4.0.30319",
                                    "clr_metadata_version": "v4.0.30319", "clr_flags": 1, "overlay_offset": 1000,
                                    "overlay_size": 24, "overlay_type": "", "overlay_unexplained": 24,
                                    "resource_count": 70, "checksum_computed": None})

    _stand_in(monkeypatch, report=types.SimpleNamespace(triage=triage))
    result = registry.dispatch("pe-triage.scan", {"path": tiny_pe, "now": 0})
    data = ok(result)
    assert data["pe"]["clr"] == {"runtime_version": "v4.0.30319", "metadata_version": "v4.0.30319",
                                 "flags": ["ILONLY"], "problem": None}
    assert data["overlay"] == {"file_offset": 1000, "size": 24, "type": None, "unexplained_bytes": 24,
                               "explained_by": []}
    assert data["pe"]["checksum"] == {"stored": "0x0", "computed": None, "matches": None}
    assert any("pe-triage.list_resources lists them all" in warning for warning in result["warnings"])


def test_long_lists_are_capped_and_marked_truncated():
    ctx = CallContext("pe-triage.scan", RAW_BYTES, Config())
    detection = types.SimpleNamespace(name="x", category="user", confidence=0.5,
                                      evidence=tuple(f"e{index}" for index in range(40)))
    out = pe_triage._detections(ctx, [detection] * (pe_triage.MAX_DETECTIONS + 1))
    assert len(out) == pe_triage.MAX_DETECTIONS and len(out[0]["evidence"]) == pe_triage.MAX_EVIDENCE
    assert ctx.truncated is True
    assert any(f"only the first {pe_triage.MAX_DETECTIONS} of" in warning for warning in ctx.warnings)
    assert any("the evidence of x is cut" in warning for warning in ctx.warnings)


# ---------------------------------------------------------------------------
# real system binaries (opt-in: BN_ORCH_REAL_BINARIES=1)
# ---------------------------------------------------------------------------

SYSTEM32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")


def _system_binary(name: str) -> str:
    path = os.path.join(SYSTEM32, name)
    if sys.platform != "win32" or not os.path.isfile(path):
        pytest.skip(f"{path} is not available on this machine")
    return path


@requires_real_binaries
def test_real_notepad(pe_registry):
    path = _system_binary("notepad.exe")
    registry = pe_registry(allowed_roots=(SYSTEM32,))
    scan = ok(registry.dispatch("pe-triage.scan", {"path": path, "now": NOW}))
    assert scan["pe"]["machine"] == "x64" and scan["pe"]["pe32_plus"] is True and scan["pe"]["dll"] is False
    assert scan["pe"]["subsystem"] == "Windows GUI" and scan["pe"]["checksum"]["matches"] is True
    assert scan["imports"]["functions"] > 50 and scan["file"]["imphash"] is not None
    assert scan["rich"] is not None and scan["rich"]["checksum_valid"] is True
    assert "Microsoft Visual C++" in {item["name"] for item in scan["detections"]}
    assert not [item for item in scan["detections"] if item["category"] in ("packer", "protector")]
    assert scan["score"] < 30
    imports = ok(registry.dispatch("pe-triage.list_imports", {"path": path, "dll": "kernel32.dll"}))
    assert imports["imphash"] == scan["file"]["imphash"]
    assert ok(registry.dispatch("pe-triage.list_exports", {"path": path}))["present"] is False
    resources = ok(registry.dispatch("pe-triage.list_resources", {"path": path}))
    assert resources["version"]["strings"] and resources["manifest"]["execution_level"] == "asInvoker"
    rich = ok(registry.dispatch("pe-triage.parse_rich_header", {"path": path}))
    assert rich["found"] is True and rich["checksum_valid"] is True and rich["entries"]
    assert all(item["comp_id"] == hex((item["tool_id"] << 16) | item["build"]) for item in rich["entries"])


@requires_real_binaries
def test_real_kernel32_exports(pe_registry):
    path = _system_binary("kernel32.dll")
    registry = pe_registry(allowed_roots=(SYSTEM32,))
    exports = ok(registry.dispatch("pe-triage.list_exports", {"path": path, "limit": 5}))
    assert exports["present"] is True and exports["dll_name"].lower() == "kernel32.dll"
    assert exports["exports"]["total"] > 1000 and exports["forwarded"] > 0
    assert exports["exports"]["returned"] == 5


@requires_real_binaries
def test_real_cmd(pe_registry):
    path = _system_binary("cmd.exe")
    registry = pe_registry(allowed_roots=(SYSTEM32,))
    scan = ok(registry.dispatch("pe-triage.scan", {"path": path, "now": NOW}))
    assert scan["pe"]["subsystem"] == "Windows console" and scan["pe"]["machine"] == "x64"
    assert not [item for item in scan["detections"] if item["category"] in ("packer", "protector")]


@requires_real_binaries
@pytest.mark.parametrize("name", ["notepad.exe", "cmd.exe"])
def test_real_binaries_match_the_plugin_report(pe_registry, name):
    """The tools agree with what the plugin's bn_adapter.run_triage computes: report.triage over the file bytes."""
    path = _system_binary(name)
    registry = pe_registry(allowed_roots=(SYSTEM32,))
    with open(path, "rb") as handle:
        content = handle.read()
    report = core("report").triage(content, name, now=NOW)
    scan = ok(registry.dispatch("pe-triage.scan", {"path": path, "now": NOW, "limit": 1000}))
    assert scan["file"]["sha256"] == report.sha256 and scan["file"]["imphash"] == report.imphash
    assert scan["pe"]["entry_point_rva"] == hex(report.entry_point) and scan["pe"]["machine"] == report.machine_name
    assert scan["score"] == report.score
    assert [item["name"] for item in scan["anomalies"]["items"]] == [item.name for item in report.anomalies]
    assert [item["name"] for item in scan["detections"]] == [item.name for item in report.detections]
    assert [item["name"] for item in scan["sections"]] == [item.name for item in report.sections]
    assert scan["resources"]["count"] == report.resource_count and scan["pe"]["pdb_path"] == report.pdb_path
    imports = ok(registry.dispatch("pe-triage.list_imports", {"path": path, "limit": 2000}))
    assert imports["imphash"] == report.imphash and imports["function_count"] == report.import_functions
    assert imports["functions"]["total"] == report.import_functions + report.delay_import_functions
    assert imports["dll_count"] == report.import_dlls and imports["delay_dll_count"] == report.delay_import_dlls
    resources = ok(registry.dispatch("pe-triage.list_resources", {"path": path, "limit": 1000}))
    assert resources["count"] == report.resource_count
    assert [(item["key"], item["value"]) for item in resources["version"]["strings"]] == list(report.version_info)
    assert resources["manifest"]["execution_level"] == (report.manifest_level or None)
    by_place = {(item["type"], item["name"], item["language"]): item["entropy"] for item in resources["resources"]["items"]}
    for item in report.resources:  # the core's entropy of the largest resources (under its 64 MiB budget)
        assert by_place[(item.type, item.name, item.language)] == item.entropy
    rich = ok(registry.dispatch("pe-triage.parse_rich_header", {"path": path}))
    assert rich["richhash"] == report.rich.richhash
    assert [(item["tool_id"], item["build"], item["count"]) for item in rich["entries"]] == [
        (entry.tool_id, entry.version, entry.count) for entry in report.rich.entries]
