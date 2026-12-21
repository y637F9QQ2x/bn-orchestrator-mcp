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
import hashlib
import json
import os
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
