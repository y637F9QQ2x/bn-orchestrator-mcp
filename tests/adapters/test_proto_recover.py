"""proto-recover adapter tests (need a proto-recover checkout: see conftest.PLUGIN_ROOTS).

PROTO_RAW below is a 346-byte synthetic fixture, bundled as a zlib-compressed, base64-encoded constant.
It is a raw buffer (no container) holding two serialized FileDescriptorProto blobs built with the plugin's
own pure wire builders (proto_recover.core.wire): "alpha.proto" (package demo.alpha, a message Widget with
two fields and an enum Color) at offset 0x40, and "beta.proto" (package demo.beta, importing alpha.proto, a
message Gadget and a service GadgetService) at offset 0xb2. No compiler, linker or third-party code
contributed a byte. The analysis finds both by the .proto name scan (flavor "unknown", method "filename").
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import importlib.util
import json
import os
import sys
import time
import zlib

import pytest
from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REQUIRE_PLUGINS

from bn_orchestrator import plugins
from bn_orchestrator.adapters import proto_recover as adapter
from bn_orchestrator.adapters.base import RAW_BYTES, StrictValidator, ToolSpec
from bn_orchestrator.config import Config
from bn_orchestrator.manifest import validate_fragment
from bn_orchestrator.registry import Registry

PROTO_RAW_SHA256 = "3223b21dddcf9245cf228fd51feaecca89905c7bba16cc2e8e31b335dd0cfc65"
PROTO_RAW = zlib.decompress(base64.b64decode(
    "eNpjYKAMcHEn5hRkJOoVFOWX5AtxpaTm5uuBRZSUuNjCM1PSU0uEuLiYMlMkGBUYNViFeLhY8hJzUyWYgDxOLWkuVuf8nPwiIXY"
    "u5iBXFwEGIU4uVvcgV1c/AcYkNrCZxhg2ciWllsAs5ARbCBKQQnaIkg4Xm3si2HKgM8rBzgA7gNtISA/hRj2IA41suHghqoNTi8"
    "oyk1OFtLmY3YF6BfXgxutBFEhhCuFyJwDDEUXb"
))

RECOVER = "proto-recover.recover"
EXPORT = "proto-recover.export_proto"
DESCRIPTOR_SET = "proto-recover.descriptor_set"
DECODE = "proto-recover.decode_descriptor"
TOOL_NAMES = (RECOVER, EXPORT, DESCRIPTOR_SET, DECODE)
ALPHA_ADDRESS = "0x40"


# ---------------------------------------------------------------------------
# fixtures and helpers
# ---------------------------------------------------------------------------


@pytest.fixture
def proto_registry(tmp_path):
    """A registry of exactly the proto-recover tools over the real plugin checkout (skips without one, fails on CI).

    Like the go-recover fixture, this builds ``Registry(adapter.TOOLS, ...)`` rather than discovering every
    adapter, so the proto-recover tests stay green whatever the state of the other adapters in the package.
    """

    def build(**overrides) -> Registry:
        manager = plugins.PluginManager(PLUGIN_ROOTS)
        if manager.package_dir("proto-recover") is None:
            message = "plugin checkout not found: proto-recover (set BN_EXTENSIONS_PATH)"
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
def proto_file(tmp_path) -> str:
    assert hashlib.sha256(PROTO_RAW).hexdigest() == PROTO_RAW_SHA256
    return write(tmp_path, "app.bin", PROTO_RAW)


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
    assert [spec.name for spec in adapter.TOOLS] == list(TOOL_NAMES)
    for spec in adapter.TOOLS:
        assert isinstance(spec, ToolSpec) and spec.plugin == "proto-recover" and len(spec.name) <= 40
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) >= set(spec.data_schema.get("properties", {}))
        assert spec.input_schema["additionalProperties"] is False and "path" in spec.input_schema["required"]
        for argument in spec.input_schema["properties"].values():
            assert argument["description"].strip()
        assert spec.requirement == RAW_BYTES and spec.bn_sources == ()
    assert adapter.PLUGIN_ID == "proto-recover" and adapter.PACKAGE == plugins.KNOWN_PLUGINS["proto-recover"]


def test_manifest_fragment_lists_exactly_the_tools():
    path = os.path.join(os.path.dirname(adapter.__file__), "..", "manifest", "proto-recover.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    fragment = validate_fragment(json.loads(raw.decode("utf-8")), "proto-recover.json")
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in adapter.TOOLS}
    assert fragment["source"] == {"repo": "y637F9QQ2x/proto-recover", "ref": "1.0.4"}


def test_missing_plugin_still_lists_the_tools(tmp_path):
    plugins.configure(())
    registry = Registry(adapter.TOOLS, Config(allowed_roots=(str(tmp_path),), include_timing=False))
    path = write(tmp_path, "app.bin", PROTO_RAW)
    for name in TOOL_NAMES:
        arguments = {"path": path, "address": ALPHA_ADDRESS} if name == DECODE else {"path": path}
        assert registry.get(name) is not None
        assert code(registry.dispatch(name, arguments)) == "plugin_unavailable", name


# ---------------------------------------------------------------------------
# conformance: every tool's output validates against its data_schema
# ---------------------------------------------------------------------------


def arguments_for(name: str, path: str) -> dict:
    return {"path": path, "address": ALPHA_ADDRESS} if name == DECODE else {"path": path}


@pytest.mark.parametrize("name", TOOL_NAMES)
def test_conformance_output_matches_the_data_schema(proto_registry, proto_file, name):
    registry = proto_registry()
    result = registry.dispatch(name, arguments_for(name, proto_file))
    data = ok(result)
    spec = registry.get(name)
    StrictValidator(spec.data_schema).validate(data)  # the registry enforces this too; assert it explicitly


# ---------------------------------------------------------------------------
# the tools on the bundled fixture
# ---------------------------------------------------------------------------


def test_recover_summarizes_both_descriptors(proto_registry, proto_file):
    result = proto_registry().dispatch(RECOVER, {"path": proto_file})
    data = ok(result)
    assert data["file"] == {"name": "app.bin", "size": len(PROTO_RAW), "format": "raw"}
    assert data["is_go_binary"] is False and data["total_files"] == 2
    files = {item["name"]: item for item in data["files"]["items"]}
    assert set(files) == {"alpha.proto", "beta.proto"}
    alpha = files["alpha.proto"]
    assert alpha["package"] == "demo.alpha" and alpha["syntax"] == "proto3" and alpha["flavor"] == "unknown"
    assert alpha["edition"] is None and alpha["well_known"] is False and alpha["conflict"] is False
    assert alpha["label"] == "protobuf_descriptor_alpha_2eproto" and alpha["address"] == ALPHA_ADDRESS
    assert alpha["counts"] == {"messages": 1, "enums": 1, "services": 0, "methods": 0, "extensions": 0, "fields": 2}
    assert alpha["copies_total"] == 1 and alpha["cpp_tables"] == [] and alpha["go_types"] is None
    copy = alpha["copies"][0]
    assert copy["method"] == "filename" and copy["region"] == "raw" and copy["compressed"] is False
    assert copy["symbol"] is None and copy["stream_size"] is None
    beta = files["beta.proto"]
    assert beta["counts"]["services"] == 1 and beta["counts"]["methods"] == 1
    assert beta["missing_imports"] == [] and beta["aliased_imports"] == []
    assert data["hints"] == [] and data["stats"]["blobs"] == 2 and data["stats"]["files"] == 2


def test_recover_pages_the_files(proto_registry, proto_file):
    result = proto_registry().dispatch(RECOVER, {"path": proto_file, "limit": 1})
    page = result["data"]["files"]
    assert page["returned"] == 1 and page["total"] == 2 and page["next_offset"] == 1
    assert result["meta"]["truncated"] is True
    assert page["items"][0]["name"] == "alpha.proto"
    second = ok(proto_registry().dispatch(RECOVER, {"path": proto_file, "offset": 1}))["files"]["items"]
    assert [item["name"] for item in second] == ["beta.proto"]


def test_export_proto_writes_compilable_text(proto_registry, proto_file):
    result = proto_registry().dispatch(EXPORT, {"path": proto_file})
    data = ok(result)
    assert data["count"] == 2
    files = {item["name"]: item for item in data["files"]["items"]}
    assert set(files) == {"alpha.proto", "beta.proto"}
    alpha = files["alpha.proto"]
    assert 'syntax = "proto3";' in alpha["text"] and "package demo.alpha;" in alpha["text"]
    assert "message Widget" in alpha["text"] and "enum Color" in alpha["text"]
    assert alpha["path"].endswith(".proto") and ".." not in alpha["path"]
    beta = files["beta.proto"]
    assert 'import "alpha.proto";' in beta["text"] and "service GadgetService" in beta["text"]


def test_export_proto_pages(proto_registry, proto_file):
    result = proto_registry().dispatch(EXPORT, {"path": proto_file, "limit": 1})
    page = result["data"]["files"]
    assert page["returned"] == 1 and page["total"] == 2 and result["meta"]["truncated"] is True


def test_descriptor_set_is_a_decodable_blob(proto_registry, proto_file):
    data = ok(proto_registry().dispatch(DESCRIPTOR_SET, {"path": proto_file}))
    assert data["file_count"] == 2 and data["size"] > 0
    raw = base64.b64decode(data["data_base64"])
    assert len(raw) == data["size"]
    assert hashlib.sha256(raw).hexdigest() == data["sha256"]
    # each entry is field 1 (LEN) of a FileDescriptorSet; both file names appear in the bytes
    assert b"alpha.proto" in raw and b"beta.proto" in raw


def test_descriptor_set_refuses_an_oversized_result(proto_registry, proto_file):
    # a tiny per-string limit forces the base64 over the cap, so the tool fails instead of truncating
    result = proto_registry(max_string_chars=256).dispatch(DESCRIPTOR_SET, {"path": proto_file})
    assert code(result) == "limit_exceeded" and "export_proto" in result["error"]["message"]


def test_decode_descriptor_returns_the_full_tree(proto_registry, proto_file):
    result = proto_registry().dispatch(DECODE, {"path": proto_file, "address": ALPHA_ADDRESS})
    data = ok(result)
    assert data["address"] == ALPHA_ADDRESS
    item = data["descriptor_file"]
    assert item["name"] == "alpha.proto" and item["method"] == "manual"
    descriptor = item["descriptor"]
    assert descriptor["name"] == "alpha.proto" and descriptor["package"] == "demo.alpha"
    assert descriptor["syntax"] == "proto3"
    assert [m["name"] for m in descriptor["message_type"]] == ["Widget"]
    assert [e["name"] for e in descriptor["enum_type"]] == ["Color"]


def test_decode_descriptor_rejects_an_address_without_a_blob(proto_registry, proto_file):
    result = proto_registry().dispatch(DECODE, {"path": proto_file, "address": "0x0"})
    assert code(result) == "invalid_input" and "no protobuf descriptor could be decoded" in result["error"]["message"]


def test_decode_descriptor_rejects_an_unmapped_address(proto_registry, proto_file):
    result = proto_registry().dispatch(DECODE, {"path": proto_file, "address": "0x7fffffff"})
    assert code(result) == "invalid_input"


# ---------------------------------------------------------------------------
# empty, non-protobuf and bad arguments
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", TOOL_NAMES)
def test_empty_file_is_unsupported(proto_registry, tmp_path, name):
    path = write(tmp_path, "empty.bin", b"")
    result = proto_registry().dispatch(name, arguments_for(name, path))
    assert code(result) == "unsupported_binary" and "is empty" in result["error"]["message"]


def test_a_file_without_descriptors_is_an_honest_empty_result(proto_registry, tmp_path):
    path = write(tmp_path, "plain.bin", b"nothing to see here, no proto descriptors at all" * 8)
    data = ok(proto_registry().dispatch(RECOVER, {"path": path}))
    assert data["total_files"] == 0 and data["files"]["items"] == []
    assert ok(proto_registry().dispatch(EXPORT, {"path": path}))["count"] == 0
    ds = ok(proto_registry().dispatch(DESCRIPTOR_SET, {"path": path}))
    assert ds["file_count"] == 0 and ds["size"] == 0


def test_bad_arguments_are_rejected_by_the_schema(proto_registry, proto_file):
    registry = proto_registry()
    assert code(registry.dispatch(RECOVER, {"path": proto_file, "limit": 0})) == "invalid_input"
    assert code(registry.dispatch(DECODE, {"path": proto_file})) == "invalid_input"  # address required
    assert code(registry.dispatch(RECOVER, {"path": proto_file, "max_blobs": 0})) == "invalid_input"


# ---------------------------------------------------------------------------
# flavor-bearing fixtures: C++ DescriptorTables, Go goTypes and compressed copies
#
# These need an ELF/PE laid out like a toolchain's output.  The plugin's own test
# builder (tests/synthbin.py) writes exactly those structures around the fixture
# descriptors from nothing but the standard library, so it is reused here rather
# than re-implemented.  It is loaded in isolation (it has no intra-package imports
# and resolves its own tests/data directory), so this never touches sys.path.
# ---------------------------------------------------------------------------


def _load_synthbin():
    """The proto-recover test binary builder, loaded from the plugin checkout, or None when it is absent."""
    manager = plugins.PluginManager(PLUGIN_ROOTS)
    package_dir = manager.package_dir("proto-recover")
    if package_dir is None:
        return None
    cached = sys.modules.get("proto_recover_synthbin")
    if cached is not None:
        return cached
    path = os.path.join(os.path.dirname(package_dir), "tests", "synthbin.py")
    spec = importlib.util.spec_from_file_location("proto_recover_synthbin", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses in the module resolve their own namespace through sys.modules
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def synth(tmp_path):
    """Factory ``synth("cpp36") -> path``: writes a synthetic fixture binary and returns its path."""
    module = _load_synthbin()
    if module is None:
        message = "plugin checkout not found: proto-recover (set BN_EXTENSIONS_PATH)"
        if REQUIRE_PLUGINS:
            pytest.fail(message)
        pytest.skip(message)

    def build(key: str) -> str:
        return write(tmp_path, key + ".bin", module.build(key).data)

    return build


def test_recover_relates_the_cpp_descriptor_tables(proto_registry, synth):
    # a position-independent ELF laid out like protoc's C++ generator output (protodesc_cold section)
    data = ok(proto_registry().dispatch(RECOVER, {"path": synth("cpp36")}))
    assert data["is_go_binary"] is False and data["total_files"] == 9 and data["file"]["format"] == "elf"
    files = {item["name"]: item for item in data["files"]["items"]}
    base = files["fixtures/base.proto"]
    assert base["flavor"] == "cpp" and base["method"] == "section" and base["go_types"] is None
    assert len(base["cpp_tables"]) == 1
    table = base["cpp_tables"][0]
    assert table["symbol"] == "descriptor_table_fixtures_2fbase_2eproto"
    assert table["num_messages"] == 1 and table["default_instances_total"] == 1
    assert len(table["default_instances"]) == 1
    instance = table["default_instances"][0]
    assert instance["message"] == "fixtures.base.Base" and instance["class"] == "fixtures::base::Base"
    assert instance["rtti"] is True and instance["vtable"].startswith("0x") and instance["vtable"] != "0x0"
    # a multi-message table lists one default instance per message, with the complete count
    kitchen = files["fixtures/p2.proto"]["cpp_tables"][0]
    assert kitchen["num_messages"] == 10 and kitchen["default_instances_total"] == 10


def test_recover_relates_the_go_types_tables(proto_registry, synth):
    # a Go executable laid out like protoc-gen-go output (rawDesc string constants and goTypes slices)
    data = ok(proto_registry().dispatch(RECOVER, {"path": synth("go")}))
    assert data["is_go_binary"] is True and data["total_files"] == 7
    files = {item["name"]: item for item in data["files"]["items"]}
    ed = files["fixtures/ed2023.proto"]
    assert ed["flavor"] == "go" and ed["cpp_tables"] == [] and ed["go_types"] is not None
    go_types = ed["go_types"]
    assert go_types["symbol"] == "example.com/fixtures/ed.file_fixtures_ed2023_proto_goTypes"
    assert go_types["kinds_checked"] is True and go_types["entries_total"] == 6
    assert len(go_types["entries"]) == 6
    entry = go_types["entries"][0]
    assert entry["kind"] == "enum" and entry["name"] == "fixtures.ed.Closed"
    assert entry["type"].startswith("0x") and entry["data"].startswith("0x")
    # a single-message file's goTypes table is ambiguous, so none is attached
    assert files["ten1.proto"]["go_types"] is None


def test_recover_reports_a_compressed_gzip_copy(proto_registry, synth):
    # golang/protobuf v1 keeps the descriptor as a gzip stream in a []byte
    data = ok(proto_registry().dispatch(RECOVER, {"path": synth("golegacy")}))
    assert data["is_go_binary"] is True and data["total_files"] == 1
    legacy = data["files"]["items"][0]
    assert legacy["name"] == "fixtures/legacy.proto" and legacy["flavor"] == "go-legacy"
    copy = legacy["copies"][0]
    assert copy["method"] == "gzip" and copy["compressed"] is True
    assert copy["stream_size"] == 376 and copy["inner_offset"] == 0
    assert copy["region"] is not None and copy["symbol"].endswith("fileDescriptor_e536998f61b2aaca")


def test_cpp_default_instance_lists_are_capped(proto_registry, synth, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_INSTANCES", 0)
    result = proto_registry().dispatch(RECOVER, {"path": synth("cpp36")})
    data = ok(result)
    assert result["meta"]["truncated"] is True
    table = {item["name"]: item for item in data["files"]["items"]}["fixtures/base.proto"]["cpp_tables"][0]
    assert table["default_instances"] == [] and table["default_instances_total"] == 1
    assert any("default instance" in warning for warning in result["warnings"])


def test_go_types_entry_lists_are_capped(proto_registry, synth, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_GO_ENTRIES", 0)
    result = proto_registry().dispatch(RECOVER, {"path": synth("go")})
    data = ok(result)
    assert result["meta"]["truncated"] is True
    go_types = {item["name"]: item for item in data["files"]["items"]}["fixtures/ed2023.proto"]["go_types"]
    assert go_types["entries"] == [] and go_types["entries_total"] == 6
    assert any("goTypes" in warning for warning in result["warnings"])


def test_per_file_lists_are_capped(proto_registry, proto_file, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_COPIES", 0)
    result = proto_registry().dispatch(RECOVER, {"path": proto_file})
    data = ok(result)
    assert result["meta"]["truncated"] is True
    alpha = {item["name"]: item for item in data["files"]["items"]}["alpha.proto"]
    assert alpha["copies"] == [] and alpha["copies_total"] == 1
    assert any("per-file lists" in warning for warning in result["warnings"])


# ---------------------------------------------------------------------------
# a descriptor with a boolean option and a 64-bit option value
# ---------------------------------------------------------------------------


def _varint(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        out.append(byte | 0x80 if value else byte)
        if not value:
            return bytes(out)


def _len_field(number: int, payload) -> bytes:
    data = payload.encode("utf-8") if isinstance(payload, str) else payload
    return _varint(number << 3 | 2) + _varint(len(data)) + data


def _varint_field(number: int, value: int) -> bytes:
    return _varint(number << 3) + _varint(value)


def test_decode_descriptor_stringifies_64bit_values_and_keeps_booleans(proto_registry, tmp_path):
    # a message with MessageOptions.map_entry (bool) and an uninterpreted option whose positive_int_value is a
    # uint64 beyond the range JSON holds exactly; the envelope refuses such integers, so the tool returns a string
    big = 1 << 60
    options = _varint_field(7, 1) + _len_field(999, _varint_field(4, big))
    message = _len_field(1, "M") + _len_field(7, options)
    descriptor = _len_field(1, "opt.proto") + _len_field(2, "demo") + _len_field(4, message) + _len_field(12, "proto3")
    path = write(tmp_path, "opt.bin", bytes(0x40) + descriptor + bytes(32))
    result = proto_registry().dispatch(DECODE, {"path": path, "address": "0x40"})
    data = ok(result)
    tree = data["descriptor_file"]["descriptor"]
    assert tree["name"] == "opt.proto" and tree["package"] == "demo"
    message_options = tree["message_type"][0]["options"]
    assert message_options["map_entry"] is True
    assert message_options["uninterpreted_option"][0]["positive_int_value"] == str(big)
    assert any("beyond the range JSON holds exactly" in warning for warning in result["warnings"])


def test_hex_wraps_a_hostile_address_outside_a_call():
    # with no call context the address is still wrapped modulo 2**64 (the warning is only attempted inside a call)
    assert adapter.current_context() is None
    assert adapter._hex(1 << 64) == "0x0"
    assert adapter._hex((1 << 64) + 0x1234) == "0x1234"


# ---------------------------------------------------------------------------
# defensive branches: a stand-in core reaches the error and warning paths
#
# The whole core stays real except the one function named, so every call still
# runs the genuine loader, locator and decoder up to the point under test.
# ---------------------------------------------------------------------------


class _Overlay:
    """A proto_recover core module with a few attributes replaced; everything else delegates to the real module."""

    def __init__(self, real, overrides):
        self._real = real
        self._overrides = overrides

    def __getattr__(self, name):
        overrides = self.__dict__["_overrides"]
        if name in overrides:
            return overrides[name]
        return getattr(self.__dict__["_real"], name)


def stand_in(monkeypatch, module_name: str, **overrides):
    """Replace named attributes of one proto-recover core module (the rest of the core stays real)."""
    real_import = plugins.import_core
    real = real_import("proto-recover", "proto_recover", module_name)
    overlay = _Overlay(real, overrides)

    def fake(plugin_id, pkg, module=""):
        return overlay if module == module_name else real_import(plugin_id, pkg, module)

    monkeypatch.setattr(plugins, "import_core", fake)
    return real


def test_recover_cancellation_becomes_a_timeout(proto_registry, proto_file, monkeypatch):
    registry = proto_registry()
    errors = plugins.import_core("proto-recover", "proto_recover", "errors")

    def analyze_file(data, *, options=None, should_cancel=None, **kwargs):
        while should_cancel is None or not should_cancel():
            time.sleep(0.01)
        raise errors.AnalysisCancelled("analysis cancelled")

    stand_in(monkeypatch, "recover", analyze_file=analyze_file)
    result = registry.dispatch(RECOVER, {"path": proto_file}, deadline=time.monotonic() + 0.3)
    assert code(result) == "timeout"


def test_recover_parse_error_becomes_analysis_failed(proto_registry, proto_file, monkeypatch):
    registry = proto_registry()
    errors = plugins.import_core("proto-recover", "proto_recover", "errors")

    def analyze_file(data, *, options=None, should_cancel=None, **kwargs):
        raise errors.ParseError("truncated descriptor", 0x10)

    stand_in(monkeypatch, "recover", analyze_file=analyze_file)
    result = registry.dispatch(RECOVER, {"path": proto_file})
    assert code(result) == "analysis_failed"
    assert "could not be decoded" in result["error"]["message"] and "truncated descriptor" in result["error"]["message"]


def test_recover_core_defect_becomes_analysis_failed(proto_registry, proto_file, monkeypatch):
    registry = proto_registry()

    def analyze_file(data, *, options=None, should_cancel=None, **kwargs):
        raise ValueError("unexpected wire type")

    stand_in(monkeypatch, "recover", analyze_file=analyze_file)
    result = registry.dispatch(RECOVER, {"path": proto_file})
    assert code(result) == "analysis_failed"
    assert "proto-recover core failed on it (ValueError" in result["error"]["message"]


def test_recover_surfaces_core_warnings(proto_registry, proto_file, monkeypatch):
    registry = proto_registry()
    real = plugins.import_core("proto-recover", "proto_recover", "recover")

    def analyze_file(data, *, options=None, should_cancel=None, **kwargs):
        recovery = real.analyze_file(data, options=options, should_cancel=should_cancel)
        return dataclasses.replace(recovery, warnings=(*recovery.warnings, "a synthetic core warning"))

    stand_in(monkeypatch, "recover", analyze_file=analyze_file)
    result = registry.dispatch(RECOVER, {"path": proto_file})
    assert ok(result)["total_files"] == 2
    assert "a synthetic core warning" in result["warnings"]


def test_export_proto_cancellation_becomes_a_timeout(proto_registry, proto_file, monkeypatch):
    registry = proto_registry()
    errors = plugins.import_core("proto-recover", "proto_recover", "errors")

    def export_plan(recovery, *, short_names=True, include_well_known=False, source="", should_cancel=None, **kwargs):
        while should_cancel is None or not should_cancel():
            time.sleep(0.01)
        raise errors.AnalysisCancelled("export cancelled")

    stand_in(monkeypatch, "recover", export_plan=export_plan)
    result = registry.dispatch(EXPORT, {"path": proto_file}, deadline=time.monotonic() + 0.4)
    assert code(result) == "timeout"


def test_export_proto_core_defect_becomes_analysis_failed(proto_registry, proto_file, monkeypatch):
    registry = proto_registry()

    def export_plan(recovery, **kwargs):
        raise ValueError("render failed")

    stand_in(monkeypatch, "recover", export_plan=export_plan)
    result = registry.dispatch(EXPORT, {"path": proto_file})
    assert code(result) == "analysis_failed" and "ValueError" in result["error"]["message"]


def test_descriptor_set_core_defect_becomes_analysis_failed(proto_registry, proto_file, monkeypatch):
    registry = proto_registry()

    def descriptor_set(recovery, *, include_well_known=True):
        raise ArithmeticError("length overflow")

    stand_in(monkeypatch, "recover", descriptor_set=descriptor_set)
    result = registry.dispatch(DESCRIPTOR_SET, {"path": proto_file})
    assert code(result) == "analysis_failed" and "ArithmeticError" in result["error"]["message"]


def test_decode_descriptor_reports_an_unmappable_container(proto_registry, proto_file, monkeypatch):
    registry = proto_registry()
    errors = plugins.import_core("proto-recover", "proto_recover", "errors")

    def load_binary(data):
        raise errors.ParseError("bad container header", 0)

    stand_in(monkeypatch, "binfmt", load_binary=load_binary)
    result = registry.dispatch(DECODE, {"path": proto_file, "address": ALPHA_ADDRESS})
    assert code(result) == "analysis_failed"
    assert "could not be mapped" in result["error"]["message"] and "bad container header" in result["error"]["message"]


def test_decode_descriptor_container_defect_is_analysis_failed(proto_registry, proto_file, monkeypatch):
    registry = proto_registry()

    def load_binary(data):
        raise LookupError("section index out of range")

    stand_in(monkeypatch, "binfmt", load_binary=load_binary)
    result = registry.dispatch(DECODE, {"path": proto_file, "address": ALPHA_ADDRESS})
    assert code(result) == "analysis_failed" and "LookupError" in result["error"]["message"]


def test_decode_descriptor_decode_at_defect_is_analysis_failed(proto_registry, proto_file, monkeypatch):
    registry = proto_registry()

    def decode_at(image, address, length=None):
        raise ValueError("decode walked off the end")

    stand_in(monkeypatch, "locate", decode_at=decode_at)
    result = registry.dispatch(DECODE, {"path": proto_file, "address": ALPHA_ADDRESS})
    assert code(result) == "analysis_failed" and "ValueError" in result["error"]["message"]


def test_decode_descriptor_recover_one_cancellation_becomes_a_timeout(proto_registry, proto_file, monkeypatch):
    registry = proto_registry()
    errors = plugins.import_core("proto-recover", "proto_recover", "errors")

    def recover_one(image, found, sections=(), others=(), *, should_cancel=None, **kwargs):
        while should_cancel is None or not should_cancel():
            time.sleep(0.01)
        raise errors.AnalysisCancelled("recover cancelled")

    stand_in(monkeypatch, "recover", recover_one=recover_one)
    result = registry.dispatch(DECODE, {"path": proto_file, "address": ALPHA_ADDRESS}, deadline=time.monotonic() + 0.4)
    assert code(result) == "timeout"


def test_decode_descriptor_recover_one_defect_is_analysis_failed(proto_registry, proto_file, monkeypatch):
    registry = proto_registry()

    def recover_one(image, found, sections=(), **kwargs):
        raise ValueError("relate failed")

    stand_in(monkeypatch, "recover", recover_one=recover_one)
    result = registry.dispatch(DECODE, {"path": proto_file, "address": ALPHA_ADDRESS})
    assert code(result) == "analysis_failed" and "ValueError" in result["error"]["message"]


def test_decode_descriptor_wraps_hostile_addresses_and_surfaces_warnings(proto_registry, proto_file, monkeypatch):
    registry = proto_registry()
    real = plugins.import_core("proto-recover", "proto_recover", "recover")

    def recover_one(image, found, sections=(), others=(), *, should_cancel=None, **kwargs):
        recovery = real.recover_one(image, found, sections, others, should_cancel=should_cancel)
        item = recovery.files[0]
        hostile = dataclasses.replace(item.found, address=1 << 64)  # past 2**64-1: a corrupt or hostile image base
        patched = dataclasses.replace(item, found=hostile, copies=(hostile,))
        return dataclasses.replace(recovery, files=(patched,), warnings=("a hostile-data warning",))

    stand_in(monkeypatch, "recover", recover_one=recover_one)
    result = registry.dispatch(DECODE, {"path": proto_file, "address": ALPHA_ADDRESS})
    item = ok(result)["descriptor_file"]
    assert item["address"] == "0x0" and item["copies"][0]["address"] == "0x0"  # 2**64 shown modulo 2**64
    assert "a hostile-data warning" in result["warnings"]
    assert any("modulo 2**64" in warning for warning in result["warnings"])
