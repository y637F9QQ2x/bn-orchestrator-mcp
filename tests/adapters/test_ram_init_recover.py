"""ram-init-recover adapter tests (need a ram-init-recover checkout: see conftest.PLUGIN_ROOTS).

The Arm firmware image below is bundled as a zlib-compressed, base64-encoded constant.  It is synthetic
(no compiler output, no third-party code): a 752-byte Cortex-M (ARMv7-M) Arm Compiler image generated
with the plugin's own test firmware builder ``tests/fwgen.py`` as
``armlink_firmware(style="v7m", anchor="self-relative",
items=default_items(0x20000000, 21, ("copy", "A", "zero")))`` -- a self-relative __scatterload that walks a
scatter-load table of three entries (a plain copy, a format-A compressed region and a zero fill).  The
packed stream in ``DECOMP_*`` is one format-A ``__decompress1`` stream produced by the builder's encoder.
"""

from __future__ import annotations

import base64
import struct
import time
import zlib
from types import SimpleNamespace

import pytest
from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REQUIRE_PLUGINS

from bn_orchestrator import plugins
from bn_orchestrator.adapters import ram_init_recover as adapter
from bn_orchestrator.adapters.base import NONE, RAW_BYTES, StrictValidator, ToolSpec
from bn_orchestrator.config import Config
from bn_orchestrator.manifest import validate_fragment
from bn_orchestrator.registry import Registry

ARM_FW_SHA256 = "91d99433148be5b4aef8b3ac9bebe4203f9c924c1530a7c71abd7e4c5d2f04d8"
ARM_FW = zlib.decompress(base64.b64decode("""
eNpjYGBScGRg4AgkEzN6NLgzejC4hwLZkUD87zkDQ4E7AwPrggkvGHiaXJpdmB7sesHPMMP9luuvy/+eFzAwMCwAYi4XgR+M1sIf2FkYLwJZ3r
KcYDqa0YblApDOZgTiH8+FP3DwT3R6ebnAXcCK+XLFiYqDAla/LwkYMWixXgj4wWLtCMQsVt+fA21UZtBivgDh/wTxoUCAkYEDSCkwMDIwrAS6
T4CJgcOBEchnYWCoZADLMTSwMig4AOmTQP41UkBFBcNwA1yZDIwcjAx8ioysgoIMTAz3X194JMkpYcjAWHiSm4nBeiWjByOTpTBTtDUHozwno+
wlBgdGNgYGtdQsFQZOBrvPx9LWeV2cysSwCxjAz48uYmXo4NUPZOBh+Mv4W7lwsWVM+KZV7Awb59SahCmyMkTe3h/IIMZQfSGYfePvA3W1wcoP
LnyXnSzVMkXwGhNDPYMIQ/hJ5bVevl8lG92/8vntufXjy1x3DaFed9bDDjzty+qvN593c/EwON2XwGjIwKOkYjPBYfayU38KQhkYH3DKaTB5MD
AqZqpzMTLIcjLICAoyMjIwAAAL26ki
"""))
ARM_BASE = 0x8000000
ARM_TABLE_BASE = 0x80000e0
ARM_TABLE_LIMIT = 0x8000110
ARM_SCATTERLOAD = 0x8000058
ARM_DESTS = [0x20000000, 0x20000140, 0x20000580]

# A synthetic GNU (newlib ST-order) reset handler that copies .data and clears .bss, with a Cortex-M vector
# table, from fwgen.gnu_firmware(order="st_new", vector=True). Mapped as a raw .bin at ARM_BASE.
GNU_FW_SHA256 = "781331016519072039d165ccc9ec04ba11dce10655e869e740a4297a27f03eb0"
GNU_FW = zlib.decompress(base64.b64decode("""
eNpjYGBScGRg4OglE/N4tLoxfFD5we3B48njxaDM9OBKxJEAFuMjEj1OPy9zenH6MCgzPhBOYDFa5PT7MsMHwR8F7gxAOxkYGBQSgHgG0AwQ3c
DIoPDvOQMDSBaElw4wAAAxBXO6
"""))

DECOMP_SIZE = 128
DECOMP_PACKED_HEX = "0018690eee7f1a5039bef07ec2347f066ed08f5dc7512447e340"
DECOMP_PLAIN_HEX = "0eee7f1a5039bef07ec2347f066ed08f5dc7512447e340" + "00" * 105

RECOVER = "ram-init-recover.recover"
DECODE_SELECTION = "ram-init-recover.decode_selection"
SCAN_STARTUP = "ram-init-recover.scan_startup_at"
DECOMPRESS = "ram-init-recover.decompress"
RAW_TOOLS = (RECOVER, DECODE_SELECTION, SCAN_STARTUP)


# ---------------------------------------------------------------------------
# fixtures and helpers
# ---------------------------------------------------------------------------


@pytest.fixture
def ram_registry(tmp_path):
    """A registry of exactly the ram-init-recover tools over the real checkout (skips without one, fails on CI)."""

    def build(**overrides) -> Registry:
        manager = plugins.PluginManager(PLUGIN_ROOTS)
        if manager.package_dir("ram-init-recover") is None:
            message = "plugin checkout not found: ram-init-recover (set BN_EXTENSIONS_PATH)"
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


def wrap_elf(data: bytes, base: int, flags: int = 5) -> bytes:
    """``data`` as a 32-bit little-endian Arm ELF with one PT_LOAD segment mapped at ``base`` (vaddr == paddr)."""
    phoff, entry_size = 52, 32
    offset = phoff + entry_size
    phdr = struct.pack("<8I", 1, offset, base, base, len(data), len(data), flags, 4)
    ident = b"\x7fELF" + bytes([1, 1, 1]) + bytes(9)
    header = ident + struct.pack("<HHIIIIIHHHHHH", 2, 40, 1, base, phoff, 0, 0x05000000, 52, entry_size, 1, 40, 0, 0)
    assert len(header) == 52
    return header + phdr + data


@pytest.fixture
def fw_bin(tmp_path) -> str:
    import hashlib

    assert hashlib.sha256(ARM_FW).hexdigest() == ARM_FW_SHA256
    return write(tmp_path, "firmware.bin", ARM_FW)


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
    names = [spec.name for spec in adapter.TOOLS]
    assert names == list(RAW_TOOLS) + [DECOMPRESS]
    for spec in adapter.TOOLS:
        assert isinstance(spec, ToolSpec) and spec.plugin == "ram-init-recover" and len(spec.name) <= 40
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) >= set(spec.data_schema.get("properties", {}))
        assert spec.input_schema["additionalProperties"] is False
        for argument in spec.input_schema["properties"].values():
            assert argument["description"].strip()
        expected = NONE if spec.name == DECOMPRESS else RAW_BYTES
        assert spec.requirement == expected
        assert spec.bn_sources == ()
        assert "path" in spec.input_schema["required"] if expected == RAW_BYTES else "path" not in \
            spec.input_schema["properties"]
    assert adapter.PLUGIN_ID == "ram-init-recover" and adapter.PACKAGE == plugins.KNOWN_PLUGINS["ram-init-recover"]


def test_manifest_fragment_lists_exactly_the_tools():
    import os

    path = os.path.join(os.path.dirname(adapter.__file__), "..", "manifest", "ram-init-recover.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    import json

    fragment = validate_fragment(json.loads(raw.decode("utf-8")), "ram-init-recover.json")
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in adapter.TOOLS}
    assert fragment["source"] == {"repo": "y637F9QQ2x/ram-init-recover", "ref": "1.0.1"}


def test_missing_plugin_still_lists_the_tools(tmp_path):
    plugins.configure(())
    registry = Registry(adapter.TOOLS, Config(allowed_roots=(str(tmp_path),), include_timing=False))
    path = write(tmp_path, "firmware.bin", ARM_FW)
    for name in RAW_TOOLS:
        args = {"path": path, "base_address": ARM_BASE}
        if name == DECODE_SELECTION:
            args.update(start=ARM_TABLE_BASE, length=ARM_TABLE_LIMIT - ARM_TABLE_BASE)
        elif name == SCAN_STARTUP:
            args.update(address=ARM_SCATTERLOAD)
        assert registry.get(name) is not None
        assert code(registry.dispatch(name, args)) == "plugin_unavailable", name
    assert registry.get(DECOMPRESS) is not None
    result = registry.dispatch(DECOMPRESS, {"data_hex": DECOMP_PACKED_HEX, "format": "A", "size": DECOMP_SIZE})
    assert code(result) == "plugin_unavailable"


# ---------------------------------------------------------------------------
# conformance on the bundled firmware (the registry validates data against data_schema)
# ---------------------------------------------------------------------------


def test_recover_a_raw_bin(ram_registry, fw_bin):
    result = ram_registry().dispatch(RECOVER, {"path": fw_bin, "base_address": "0x8000000"})
    data = ok(result)
    assert data["image"] == {"format": "raw", "regions": 1}
    assert data["summary"] == {"tables": 1, "entries": 3, "applicable": 3}
    assert len(data["tables"]) == 1
    table = data["tables"][0]
    assert table["dialect"] == "armlink" and table["anchor_kind"] == "pattern" and table["applicable"] == 3
    assert table["entries"] == 3 and table["partial"] is False
    items = data["entries"]["items"]
    assert [item["kind"] for item in items] == ["copy", "lz_rle", "zero"]
    assert [item["dst"] for item in items] == [hex(d) for d in ARM_DESTS]
    assert all(item["status"] == "ok" and item["evidence"] == "fingerprint" for item in items)
    assert items[0]["handler"] is not None and items[0]["src"] is not None and items[0]["size"] == 256
    # the armlink zero entry keeps the raw load-field word (0 here) as its source, not null
    assert items[2]["kind"] == "zero" and items[2]["src"] == "0x0" and items[2]["packed_size"] is None
    assert items[2]["size"] == 64
    plans = data["region_plans"]
    assert [p["has_data"] for p in plans] == [True, True, False]
    assert [p["length"] for p in plans] == [256, 1024, 64]
    assert [p["start"] for p in plans] == [hex(d) for d in ARM_DESTS]
    assert all(p["executable"] is False for p in plans)
    assert data["budget_note"] == "" and data["warnings"] == []
    assert {stat["label"] for stat in data["stats"]} >= {"Init tables", "Applicable entries"}
    assert result["meta"]["bytes_read"] == len(ARM_FW)


def test_recover_executable_copies_marks_payload_regions(ram_registry, fw_bin):
    data = ok(ram_registry().dispatch(RECOVER, {"path": fw_bin, "base_address": ARM_BASE,
                                                "executable_copies": True}))
    plans = data["region_plans"]
    assert [p["executable"] for p in plans] == [True, True, False]  # payload regions only


def test_recover_pages_the_entries(ram_registry, fw_bin):
    result = ram_registry().dispatch(RECOVER, {"path": fw_bin, "base_address": ARM_BASE, "limit": 2})
    page = result["data"]["entries"]
    assert page["total"] == 3 and page["returned"] == 2 and page["next_offset"] == 2 and page["truncated"] is True
    assert result["meta"]["truncated"] is True


def test_recover_a_gnu_image(ram_registry, tmp_path):
    import hashlib

    assert hashlib.sha256(GNU_FW).hexdigest() == GNU_FW_SHA256
    path = write(tmp_path, "gnu.bin", GNU_FW)
    data = ok(ram_registry().dispatch(RECOVER, {"path": path, "base_address": ARM_BASE}))
    assert len(data["tables"]) == 1 and data["tables"][0]["dialect"] == "gnu"
    items = data["entries"]["items"]
    assert [item["kind"] for item in items] == ["copy", "zero"]
    assert all(item["handler"] is None and item["evidence"] == "pattern" for item in items)
    assert items[0]["src"] is not None and items[1]["src"] is None  # the zero entry has no source
    assert [p["has_data"] for p in data["region_plans"]] == [True, False]


def test_recover_an_elf_file(ram_registry, tmp_path):
    path = write(tmp_path, "firmware.elf", wrap_elf(ARM_FW, ARM_BASE))
    data = ok(ram_registry().dispatch(RECOVER, {"path": path}))
    assert data["image"] == {"format": "elf", "regions": 1}
    assert data["summary"] == {"tables": 1, "entries": 3, "applicable": 3}
    assert [item["kind"] for item in data["entries"]["items"]] == ["copy", "lz_rle", "zero"]


def test_recover_warns_when_base_given_for_an_elf(ram_registry, tmp_path):
    path = write(tmp_path, "firmware.elf", wrap_elf(ARM_FW, ARM_BASE))
    result = ram_registry().dispatch(RECOVER, {"path": path, "base_address": ARM_BASE})
    assert ok(result)["image"]["format"] == "elf"
    assert any("base_address was ignored" in warning for warning in result["warnings"])


def test_decode_selection_reads_the_table_range(ram_registry, fw_bin):
    data = ok(ram_registry().dispatch(DECODE_SELECTION, {
        "path": fw_bin, "base_address": ARM_BASE,
        "start": hex(ARM_TABLE_BASE), "length": ARM_TABLE_LIMIT - ARM_TABLE_BASE}))
    assert len(data["tables"]) == 1 and data["tables"][0]["anchor_kind"] == "selection"
    assert data["tables"][0]["dialect"] == "armlink"
    assert data["summary"]["entries"] == 3 and data["summary"]["applicable"] == 3


def test_decode_selection_of_a_non_table_range_is_honest(ram_registry, fw_bin):
    result = ram_registry().dispatch(DECODE_SELECTION, {
        "path": fw_bin, "base_address": ARM_BASE, "start": hex(ARM_BASE + 2), "length": 8})
    data = ok(result)
    assert data["tables"] == [] and data["summary"]["tables"] == 0
    assert any("not an init table" in warning for warning in data["warnings"])


def test_scan_startup_at_the_scatterload_routine(ram_registry, fw_bin):
    data = ok(ram_registry().dispatch(SCAN_STARTUP, {
        "path": fw_bin, "base_address": ARM_BASE, "address": hex(ARM_SCATTERLOAD)}))
    assert data["tables"] and data["tables"][0]["anchor_kind"] == "pattern"
    assert data["summary"]["entries"] == 3


def test_scan_startup_without_a_table_is_honest(ram_registry, fw_bin):
    data = ok(ram_registry().dispatch(SCAN_STARTUP, {
        "path": fw_bin, "base_address": ARM_BASE, "address": hex(ARM_BASE)}))
    assert data["tables"] == []
    assert any("no init table" in warning for warning in data["warnings"])


def test_decompress_format_a(ram_registry):
    result = ram_registry().dispatch(DECOMPRESS, {"data_hex": DECOMP_PACKED_HEX, "format": "A", "size": DECOMP_SIZE})
    data = ok(result)
    assert data["output"]["size"] == DECOMP_SIZE and data["output"]["truncated"] is True
    assert data["output"]["hex"] == DECOMP_PLAIN_HEX[:128]  # the first 64 decoded bytes
    assert data["consumed"] == len(bytes.fromhex(DECOMP_PACKED_HEX))


def test_decompress_short_output_is_not_truncated(ram_registry):
    # L = 2 (one literal 'A'), bit 3 set, M = 3: 'A' * 6 (format A), from the plugin's own lz tests
    result = ram_registry().dispatch(DECOMPRESS, {"data_hex": "3a4101", "format": "A", "size": 6})
    data = ok(result)
    assert data["output"]["size"] == 6 and data["output"]["truncated"] is False
    assert data["output"]["hex"] == b"AAAAAA".hex() and data["consumed"] == 3


def test_decompress_format_b(ram_registry):
    # L = 1 (extension byte), one literal 'A' (format B), from the plugin's own lz tests
    result = ram_registry().dispatch(DECOMPRESS, {"data_hex": "02004100", "format": "B", "size": 1})
    data = ok(result)
    assert data["output"]["size"] == 1 and data["output"]["hex"] == b"A".hex()


# ---------------------------------------------------------------------------
# error paths
# ---------------------------------------------------------------------------


def test_raw_image_needs_a_base_address(ram_registry, fw_bin):
    result = ram_registry().dispatch(RECOVER, {"path": fw_bin})
    assert code(result) == "invalid_input" and "base_address" in result["error"]["message"]


@pytest.mark.parametrize("name", RAW_TOOLS)
def test_empty_file_is_unsupported(ram_registry, tmp_path, name):
    path = write(tmp_path, "empty.bin", b"")
    args = {"path": path, "base_address": ARM_BASE}
    if name == DECODE_SELECTION:
        args.update(start="0x0", length=16)
    elif name == SCAN_STARTUP:
        args.update(address="0x0")
    result = ram_registry().dispatch(name, args)
    assert code(result) == "unsupported_binary" and "is empty" in result["error"]["message"]


def test_a_64_bit_elf_is_unsupported(ram_registry, tmp_path):
    data = bytearray(wrap_elf(ARM_FW, ARM_BASE))
    data[4] = 2  # ELFCLASS64
    path = write(tmp_path, "wide.elf", bytes(data))
    result = ram_registry().dispatch(RECOVER, {"path": path})
    assert code(result) == "unsupported_binary" and "32-bit little-endian" in result["error"]["message"]


def test_decompress_rejects_a_malformed_stream(ram_registry):
    result = ram_registry().dispatch(DECOMPRESS, {"data_hex": "000000", "format": "A", "size": 1})
    assert code(result) == "invalid_input" and "literal count of zero" in result["error"]["message"]


def test_decompress_rejects_the_wrong_size(ram_registry):
    result = ram_registry().dispatch(DECOMPRESS, {"data_hex": DECOMP_PACKED_HEX, "format": "A", "size": 1})
    assert code(result) == "invalid_input" and "more than" in result["error"]["message"]


def test_decompress_output_above_the_file_limit(ram_registry):
    result = ram_registry().dispatch(DECOMPRESS, {"data_hex": "00", "format": "A", "size": 9007199254740991})
    assert code(result) == "limit_exceeded"


def test_bad_arguments_are_rejected_by_the_schema(ram_registry, fw_bin):
    registry = ram_registry()
    assert code(registry.dispatch(DECOMPRESS, {"data_hex": "00", "format": "C", "size": 1})) == "invalid_input"
    assert code(registry.dispatch(DECOMPRESS, {"data_hex": "00", "format": "A"})) == "invalid_input"
    assert code(registry.dispatch(RECOVER, {"path": fw_bin, "base_address": ARM_BASE, "limit": 0})) == "invalid_input"
    assert code(registry.dispatch(RECOVER, {"path": fw_bin, "base_address": ARM_BASE,
                                            "max_region_mib": 999})) == "invalid_input"


def test_base_address_outside_the_32_bit_space_is_rejected(ram_registry, fw_bin):
    result = ram_registry().dispatch(RECOVER, {"path": fw_bin, "base_address": "0x100000000"})
    assert code(result) == "invalid_input" and "32-bit address space" in result["error"]["message"]


def test_a_truncated_elf_is_analysis_failed(ram_registry, tmp_path):
    path = write(tmp_path, "cut.elf", wrap_elf(ARM_FW, ARM_BASE)[:60])  # header, but the segment table is cut
    result = ram_registry().dispatch(RECOVER, {"path": path})
    assert code(result) == "analysis_failed"


def test_an_elf_without_loadable_segments_is_unsupported(ram_registry, tmp_path):
    phoff, entry_size = 52, 32
    phdr = struct.pack("<8I", 4, phoff + entry_size, 0, 0, 4, 4, 4, 4)  # one PT_NOTE segment, no PT_LOAD
    ident = b"\x7fELF" + bytes([1, 1, 1]) + bytes(9)
    header = ident + struct.pack("<HHIIIIIHHHHHH", 2, 40, 1, 0, phoff, 0, 0x05000000, 52, entry_size, 1, 40, 0, 0)
    path = write(tmp_path, "note.elf", header + phdr + b"note")
    result = ram_registry().dispatch(RECOVER, {"path": path})
    assert code(result) == "unsupported_binary" and "no loadable segments" in result["error"]["message"]


def test_decompress_cancellation_becomes_a_timeout(ram_registry):
    # 255 zeros per two-byte token: decoding ~140 KiB polls for cancellation past the first 64 KiB
    stream = "01ff" * 700
    result = ram_registry().dispatch(DECOMPRESS, {"data_hex": stream, "format": "A", "size": 140_000},
                                     deadline=time.monotonic() - 1)
    assert code(result) == "timeout"


# ---------------------------------------------------------------------------
# defensive branches reached with a stand-in core
# ---------------------------------------------------------------------------


def stand_in(monkeypatch, analyze):
    """Replace core.recover.analyze (the rest of the core stays real) to reach _run's failure branches."""
    real_import = plugins.import_core
    real = real_import("ram-init-recover", "ram_init_recover", "recover")

    def fake(plugin_id, pkg, module=""):
        if module == "recover":
            return SimpleNamespace(analyze=analyze, decode_selection=real.decode_selection,
                                   scan_startup_at=real.scan_startup_at, plan=real.plan)
        return real_import(plugin_id, pkg, module)

    monkeypatch.setattr(plugins, "import_core", fake)
    return real


def test_core_cancellation_becomes_a_timeout(ram_registry, fw_bin, monkeypatch):
    registry = ram_registry()
    errors = plugins.import_core("ram-init-recover", "ram_init_recover", "errors")

    def analyze(image, *, symbols, name_at, entries, default_thumb, options, progress=None, should_cancel=None):
        while not should_cancel():
            time.sleep(0.01)
        raise errors.AnalysisCancelled("cancelled")

    stand_in(monkeypatch, analyze)
    result = registry.dispatch(RECOVER, {"path": fw_bin, "base_address": ARM_BASE}, deadline=time.monotonic() + 0.3)
    assert code(result) == "timeout"


def test_a_core_parse_error_becomes_analysis_failed(ram_registry, fw_bin, monkeypatch):
    registry = ram_registry()
    errors = plugins.import_core("ram-init-recover", "ram_init_recover", "errors")

    def analyze(image, **kwargs):
        raise errors.ParseError("corrupt init table", 0x40)

    stand_in(monkeypatch, analyze)
    result = registry.dispatch(RECOVER, {"path": fw_bin, "base_address": ARM_BASE})
    assert code(result) == "analysis_failed" and "corrupt init table (at 0x40)" in result["error"]["message"]


def test_an_unexpected_core_exception_becomes_analysis_failed(ram_registry, fw_bin, monkeypatch):
    registry = ram_registry()

    def analyze(image, **kwargs):
        raise IndexError("index out of range")

    stand_in(monkeypatch, analyze)
    result = registry.dispatch(RECOVER, {"path": fw_bin, "base_address": ARM_BASE})
    assert code(result) == "analysis_failed" and "IndexError" in result["error"]["message"]
