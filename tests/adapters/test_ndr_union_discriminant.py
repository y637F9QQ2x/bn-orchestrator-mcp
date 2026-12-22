"""ndr-union-discriminant adapter tests (need a checkout: BN_EXTENSIONS_PATH or the suite directory).

Every input is synthetic and built here: a minimal PE32+ image whose .rdata holds an NDR type format
string laid out exactly as the MIDL ABI describes a union, so the scanner has real, documented unions to
decode at known addresses. No compiler, linker or Windows DLL contributes a byte.

The registry is built from this adapter's own tools (not ``Registry.discover``), so these tests do not
depend on which other adapters exist; ``tests/test_manifest.py`` checks discovery and the manifest.
"""

from __future__ import annotations

import json
import os
import struct
import threading
from typing import List, Sequence, Tuple

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import ndr_union_discriminant as nud
from bn_orchestrator.adapters.base import StrictValidator
from bn_orchestrator.config import Config
from bn_orchestrator.manifest import load_fragments
from bn_orchestrator.registry import Registry
from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REQUIRE_PLUGINS, TINY_PE

TOOL_NAMES = ["ndr-union-discriminant.scan", "ndr-union-discriminant.scan_bytes"]

# FC opcodes and flags of the MIDL ABI used by the fixtures.
FC_LONG = 0x08
FC_SHORT = 0x06
FC_UP = 0x12
FC_ENCAPSULATED_UNION = 0x2A
FC_NON_ENCAPSULATED_UNION = 0x2B
MAGIC_SIMPLE = 0x80
FC_TOP_LEVEL_CONFORMANCE = 0x20
FC_CONSTANT_CONFORMANCE = 0x40

_SCN_CNT_CODE = 0x00000020
_SCN_CNT_INITIALIZED = 0x00000040
_SCN_MEM_EXECUTE = 0x20000000
_SCN_MEM_READ = 0x40000000
RDATA_FLAGS = _SCN_CNT_INITIALIZED | _SCN_MEM_READ
TEXT_FLAGS = _SCN_CNT_CODE | _SCN_MEM_EXECUTE | _SCN_MEM_READ

DEFAULT_BASE = 0x180000000
PAGE = 0x1000


# ---------------------------------------------------------------------------
# synthetic NDR format strings and PE images
# ---------------------------------------------------------------------------

class FormatString:
    """A growable NDR type-format-string blob with records placed at known offsets."""

    def __init__(self) -> None:
        self.buf = bytearray()
        self._fixups: List[Tuple[int, int]] = []

    def raw(self, data: bytes) -> int:
        offset = len(self.buf)
        self.buf += bytes(data)
        return offset

    def pointer_descriptor(self, fc: int = FC_UP) -> int:
        return self.raw(bytes([fc, 0x08, 0x00, 0x00]))

    def _arm_word(self, arm: Tuple[str, int], field_offset: int) -> bytes:
        kind, value = arm
        if kind == "simple":
            return struct.pack("<H", (MAGIC_SIMPLE << 8) | (value & 0xFF))
        if kind == "empty":
            return struct.pack("<H", 0)
        if kind == "none":
            return struct.pack("<H", 0xFFFF)
        if kind == "offset":
            self._fixups.append((field_offset, value))
            return struct.pack("<H", 0)
        raise ValueError(f"unknown arm kind {kind!r}")

    def _arm_block(self, body: bytearray, start: int, arms: Sequence[Tuple[str, int]],
                   default: Tuple[str, int], memory_size: int) -> None:
        body += struct.pack("<H", memory_size)
        body += struct.pack("<H", len(arms) & 0x0FFF)
        for case, arm in enumerate(arms):
            body += struct.pack("<I", case + 1)
            body += self._arm_word(arm, start + len(body))
        body += self._arm_word(default, start + len(body))

    def encapsulated_union(self, switch_fc: int, arms, default=("empty", 0), increment: int = 4,
                           memory_size: int = 8) -> int:
        start = len(self.buf)
        body = bytearray([FC_ENCAPSULATED_UNION, ((increment & 0xF) << 4) | (switch_fc & 0xF)])
        self._arm_block(body, start, list(arms), default, memory_size)
        self.buf += body
        return start

    def non_encapsulated_union(self, switch_fc: int, arms, default=("empty", 0), *, constant_switch: bool = False,
                               corr_offset: int = -8, corr_op: int = 0x00, memory_size: int = 8) -> int:
        start = len(self.buf)
        body = bytearray([FC_NON_ENCAPSULATED_UNION, switch_fc & 0xFF])
        flag = FC_CONSTANT_CONFORMANCE if constant_switch else FC_TOP_LEVEL_CONFORMANCE
        body.append(flag | (switch_fc & 0x0F))
        body.append(corr_op & 0xFF)
        body += struct.pack("<h", corr_offset)
        body += struct.pack("<h", 2)
        self._arm_block(body, start, list(arms), default, memory_size)
        self.buf += body
        return start

    def finish(self) -> bytes:
        for field_offset, target in self._fixups:
            struct.pack_into("<h", self.buf, field_offset, target - field_offset)
        self._fixups = []
        return bytes(self.buf)


def simple(fc: int) -> Tuple[str, int]:
    return ("simple", fc)


def pointer(target: int) -> Tuple[str, int]:
    return ("offset", target)


def build_pe(blob: bytes, *, rva: int = PAGE, name: str = ".rdata", characteristics: int = RDATA_FLAGS,
             base: int = DEFAULT_BASE, magic_override: bytes = b"") -> bytes:
    """A minimal PE32+ image mapping ``blob`` at ``rva`` (headers in the first 0x400 bytes)."""
    header_size = 0x400
    size_optional = 0xF0
    raw_size = len(blob) + (-len(blob) % 0x200)
    out = bytearray(header_size + raw_size)
    out[header_size:header_size + len(blob)] = blob
    out[0:2] = b"MZ"
    pe_off = 0x80
    struct.pack_into("<I", out, 0x3C, pe_off)
    optional = bytearray(size_optional)
    struct.pack_into("<H", optional, 0, 0x20B)
    struct.pack_into("<Q", optional, 24, base)
    if magic_override:
        optional[0:2] = magic_override
    coff = struct.pack("<4sHHIIIHH", b"PE\x00\x00", 0x8664, 1, 0, 0, 0, size_optional, 0x0022)
    table = struct.pack("<8sIIIIIIHHI", name.encode("ascii")[:8].ljust(8, b"\x00"),
                        len(blob), rva, raw_size, header_size, 0, 0, 0, 0, characteristics)
    header = coff + bytes(optional) + table
    out[pe_off:pe_off + len(header)] = header
    return bytes(out)


def union_blob() -> Tuple[bytes, int, int]:
    """A blob with a client-settable mixed union (type-confusion) and a scalar-only encapsulated union."""
    fs = FormatString()
    ptr = fs.pointer_descriptor(FC_UP)
    tc = fs.non_encapsulated_union(FC_LONG, [simple(FC_LONG), pointer(ptr)])
    scalar = fs.encapsulated_union(FC_LONG, [simple(FC_LONG), simple(FC_SHORT)])
    return fs.finish(), tc, scalar


def write(tmp_path, name: str, content: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(content)
    return str(path)


# ---------------------------------------------------------------------------
# registries and helpers
# ---------------------------------------------------------------------------

@pytest.fixture
def nud_registry(tmp_path):
    def build() -> Registry:
        if plugins.PluginManager(PLUGIN_ROOTS).package_dir(nud.PLUGIN_ID) is None:
            message = "plugin checkout not found: ndr-union-discriminant (set BN_EXTENSIONS_PATH)"
            if REQUIRE_PLUGINS:
                pytest.fail(message)
            pytest.skip(message)
        config = Config(extension_paths=PLUGIN_ROOTS, allowed_roots=(FIXTURES_DIR, str(tmp_path)),
                        include_timing=False)
        plugins.configure(config.extension_paths)
        return Registry(nud.TOOLS, config)

    return build


@pytest.fixture
def reg(nud_registry):
    return nud_registry()


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def code_of(result) -> str:
    assert result["ok"] is False, result["data"]
    return result["error"]["code"]


def finding_at(data, address: int):
    wanted = f"0x{address:x}"
    return next((item for item in data["findings"]["items"] if item["address"] == wanted), None)


# ---------------------------------------------------------------------------
# tool specifications and manifest
# ---------------------------------------------------------------------------

def test_tool_specs_are_valid():
    assert [spec.name for spec in nud.TOOLS] == TOOL_NAMES
    requirements = {spec.name: spec.requirement for spec in nud.TOOLS}
    assert requirements == {"ndr-union-discriminant.scan": "raw_bytes",
                            "ndr-union-discriminant.scan_bytes": "none"}
    for spec in nud.TOOLS:
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object" and spec.data_schema["required"]
        assert spec.input_schema["additionalProperties"] is False
        assert len(spec.name) <= 40
        assert spec.bn_sources == ()
    scan = next(s for s in nud.TOOLS if s.name == "ndr-union-discriminant.scan")
    assert "path" in scan.input_schema["required"]
    sbytes = next(s for s in nud.TOOLS if s.name == "ndr-union-discriminant.scan_bytes")
    assert "path" not in sbytes.input_schema["properties"] and "analysis" not in sbytes.input_schema["properties"]


def test_manifest_fragment_matches_the_tools():
    fragment = next(item for item in load_fragments() if item["plugin_id"] == "ndr-union-discriminant")
    assert fragment["package"] == "ndr_union_discriminant"
    assert fragment["source"] == {"repo": "y637F9QQ2x/ndr-union-discriminant", "ref": "1.0.1"}
    assert "the 1.0.0 release tag" in fragment["note"]
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in nud.TOOLS}
    path = os.path.join(os.path.dirname(nud.__file__), "..", "manifest", "ndr-union-discriminant.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw and json.loads(raw.decode("utf-8")) == fragment


def test_missing_plugin_still_lists_the_tools(tmp_path):
    registry = Registry(nud.TOOLS, Config(allowed_roots=(FIXTURES_DIR, str(tmp_path)), include_timing=False))
    calls = {
        "ndr-union-discriminant.scan": {"path": TINY_PE},
        "ndr-union-discriminant.scan_bytes": {"data_hex": "2a480800"},
    }
    for name, arguments in calls.items():
        assert registry.get(name) is not None
        assert code_of(registry.dispatch(name, arguments)) == "plugin_unavailable", name


# ---------------------------------------------------------------------------
# ndr-union-discriminant.scan
# ---------------------------------------------------------------------------

def test_scan_flags_a_type_confusion_union(reg, tmp_path):
    blob, tc, _scalar = union_blob()
    result = reg.dispatch("ndr-union-discriminant.scan", {"path": write(tmp_path, "rpc.dll", build_pe(blob))})
    data = ok(result)
    assert data["file"]["name"] == "rpc.dll" and data["file"]["size"] == len(build_pe(blob))
    assert data["image"] == {"machine_id": "0x8664", "pointer_size": 8, "image_base": "0x180000000", "sections": 1}
    assert data["caps"] == {"findings_capped": False, "candidates_capped": False, "coverage_capped": False}
    assert result["meta"]["truncated"] is False and result["meta"]["bytes_read"] == len(build_pe(blob))
    item = finding_at(data, DEFAULT_BASE + PAGE + tc)
    assert item is not None
    assert item["kind"] == "non-encapsulated" and item["verdict"] == "type-confusion-precondition"
    assert item["switch_name"] == "FC_LONG" and item["switch_fc"] == FC_LONG
    assert item["client_settable_switch"] is True and item["increment"] is None
    assert "mixed-pointer-scalar" in item["flags"] and "client-settable-switch" in item["flags"]
    assert item["category_counts"]["scalar"] >= 1 and item["category_counts"]["pointer"] >= 1
    assert item["correlation"]["client_settable"] is True and item["correlation"]["type"]
    categories = {arm["category"] for arm in item["arms"]}
    assert {"scalar", "pointer"} <= categories
    assert data["verdict_counts"]["type-confusion-precondition"] >= 1


def test_scan_hides_scalar_unions_by_default_and_reports_them_on_request(reg, tmp_path):
    blob, _tc, scalar = union_blob()
    path = write(tmp_path, "rpc.dll", build_pe(blob))
    default = ok(reg.dispatch("ndr-union-discriminant.scan", {"path": path}))
    assert finding_at(default, DEFAULT_BASE + PAGE + scalar) is None
    verbose = ok(reg.dispatch("ndr-union-discriminant.scan", {"path": path, "report_scalar_unions": True}))
    item = finding_at(verbose, DEFAULT_BASE + PAGE + scalar)
    assert item is not None and item["kind"] == "encapsulated" and item["verdict"] == "scalar-union"
    assert item["increment"] == 4 and item["correlation"] is None and item["client_settable_switch"] is True


def test_scan_only_finds_unions_in_executable_sections_with_the_option(reg, tmp_path):
    blob, tc, _scalar = union_blob()
    path = write(tmp_path, "code.dll", build_pe(blob, name=".text", characteristics=TEXT_FLAGS))
    default = ok(reg.dispatch("ndr-union-discriminant.scan", {"path": path}))
    assert finding_at(default, DEFAULT_BASE + PAGE + tc) is None
    scanned = ok(reg.dispatch("ndr-union-discriminant.scan", {"path": path, "scan_all_sections": True}))
    assert finding_at(scanned, DEFAULT_BASE + PAGE + tc) is not None


def test_scan_pages_the_findings(reg, tmp_path):
    blob, _tc, _scalar = union_blob()
    path = write(tmp_path, "rpc.dll", build_pe(blob))
    result = reg.dispatch("ndr-union-discriminant.scan", {"path": path, "report_scalar_unions": True, "limit": 1})
    page = ok(result)["findings"]
    assert page["returned"] == 1 and page["total"] >= 2 and page["next_offset"] == 1
    assert result["meta"]["truncated"] is True


@pytest.mark.parametrize("name, content", [
    ("x.elf", b"\x7fELF" + bytes(60)),
    ("dos.exe", b"MZ" + bytes(62)),
    ("empty.bin", b""),
])
def test_scan_refuses_other_formats(reg, tmp_path, name, content):
    result = reg.dispatch("ndr-union-discriminant.scan", {"path": write(tmp_path, name, content)})
    assert code_of(result) == "unsupported_binary"


def test_scan_reports_a_damaged_pe(reg, tmp_path):
    blob, _tc, _scalar = union_blob()
    damaged = build_pe(blob, magic_override=b"\x99\x99")
    result = reg.dispatch("ndr-union-discriminant.scan", {"path": write(tmp_path, "bad.dll", damaged)})
    assert code_of(result) == "analysis_failed"
    assert "cannot be parsed as a PE image" in result["error"]["message"]


def test_scan_reports_scan_caps(reg, tmp_path, monkeypatch):
    unions = plugins.import_core(nud.PLUGIN_ID, nud.PACKAGE, "unions")

    class FakeAudit:
        findings: list = []
        scanned_bytes = 100
        candidates_examined = 7
        unions_decoded = 9
        findings_capped = True
        candidates_capped = False
        coverage_capped = False
        warnings = ["a scan cap was reached; at least 9 unions exist"]

        def verdict_counts(self):
            return {}

    monkeypatch.setattr(unions, "audit_image", lambda *a, **k: FakeAudit())
    blob, _tc, _scalar = union_blob()
    result = reg.dispatch("ndr-union-discriminant.scan", {"path": write(tmp_path, "rpc.dll", build_pe(blob))})
    data = ok(result)
    assert data["caps"]["findings_capped"] is True and data["unions_decoded"] == 9
    assert result["meta"]["truncated"] is True
    assert any("a scan cap was reached" in item for item in result["warnings"])


def test_scan_maps_core_cancellation_to_cancelled(reg, tmp_path, monkeypatch):
    unions = plugins.import_core(nud.PLUGIN_ID, nud.PACKAGE, "unions")
    errors = plugins.import_core(nud.PLUGIN_ID, nud.PACKAGE, "errors")
    event = threading.Event()

    def fake(*args, should_cancel=None, **kwargs):
        event.set()
        raise errors.AnalysisCancelled("stopped")

    monkeypatch.setattr(unions, "audit_image", fake)
    blob, _tc, _scalar = union_blob()
    result = reg.dispatch("ndr-union-discriminant.scan", {"path": write(tmp_path, "rpc.dll", build_pe(blob))},
                          cancel_event=event)
    assert code_of(result) == "cancelled"


# ---------------------------------------------------------------------------
# ndr-union-discriminant.scan_bytes
# ---------------------------------------------------------------------------

def test_scan_bytes_flags_a_union_at_the_base(reg):
    blob, tc, _scalar = union_blob()
    base = DEFAULT_BASE + PAGE
    result = reg.dispatch("ndr-union-discriminant.scan_bytes", {"data_hex": blob.hex(), "base": hex(base)})
    data = ok(result)
    assert data["region"] == {"base": hex(base), "size": len(blob)}
    item = finding_at(data, base + tc)
    assert item is not None and item["verdict"] == "type-confusion-precondition"
    assert any("outside the supplied bytes" in w for w in result["warnings"])


def test_scan_bytes_default_base_is_zero(reg):
    blob, tc, _scalar = union_blob()
    data = ok(reg.dispatch("ndr-union-discriminant.scan_bytes", {"data_hex": blob.hex()}))
    assert data["region"]["base"] == "0x0"
    assert finding_at(data, tc) is not None


def test_scan_bytes_reports_scalar_unions_on_request(reg):
    blob, _tc, scalar = union_blob()
    default = ok(reg.dispatch("ndr-union-discriminant.scan_bytes", {"data_hex": blob.hex()}))
    assert finding_at(default, scalar) is None
    verbose = ok(reg.dispatch("ndr-union-discriminant.scan_bytes",
                              {"data_hex": blob.hex(), "report_scalar_unions": True}))
    assert finding_at(verbose, scalar) is not None


def test_scan_bytes_pages_the_findings(reg):
    blob, _tc, _scalar = union_blob()
    result = reg.dispatch("ndr-union-discriminant.scan_bytes",
                          {"data_hex": blob.hex(), "report_scalar_unions": True, "limit": 1})
    page = ok(result)["findings"]
    assert page["returned"] == 1 and page["total"] >= 2 and result["meta"]["truncated"] is True


def test_scan_bytes_maps_core_cancellation_to_timeout(reg, monkeypatch):
    unions = plugins.import_core(nud.PLUGIN_ID, nud.PACKAGE, "unions")
    errors = plugins.import_core(nud.PLUGIN_ID, nud.PACKAGE, "errors")
    event = threading.Event()

    def fake(*args, should_cancel=None, **kwargs):
        event.set()
        raise errors.AnalysisCancelled("stopped")

    monkeypatch.setattr(unions, "scan_space", fake)
    blob, _tc, _scalar = union_blob()
    result = reg.dispatch("ndr-union-discriminant.scan_bytes", {"data_hex": blob.hex()}, cancel_event=event)
    assert code_of(result) == "cancelled"


def test_scan_bytes_rejects_odd_hex(reg):
    assert code_of(reg.dispatch("ndr-union-discriminant.scan_bytes", {"data_hex": "2a4"})) == "invalid_input"


# ---------------------------------------------------------------------------
# address helper
# ---------------------------------------------------------------------------

def test_opt_addr_rejects_out_of_range_values():
    assert nud._opt_addr(0) == "0x0"
    assert nud._opt_addr(0x140000000) == "0x140000000"
    assert nud._opt_addr(-1) is None
    assert nud._opt_addr((1 << 64)) is None
    assert nud._opt_addr(None) is None
    assert nud._opt_addr(True) is None
