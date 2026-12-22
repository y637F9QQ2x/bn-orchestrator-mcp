"""net-order adapter tests (need a net-order checkout: see the conftest plugin_registry fixture).

The whole net-order core is pure stdlib and none of its exposed tools reads a file: render_constant and
decode_data take Binary Ninja data inline (a constant and its context, or raw bytes as hex), and
classify_type and list_rules are pure computation.  So the fixtures here are small inline constants (a
Linux sockaddr_in, a sockaddr field, a merged-store span), not a bundled binary.
"""

from __future__ import annotations

import json
import os

import pytest
from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REQUIRE_PLUGINS

from bn_orchestrator import plugins
from bn_orchestrator.adapters import net_order as adapter
from bn_orchestrator.adapters.base import BN_ANALYSIS, NONE, StrictValidator, ToolSpec
from bn_orchestrator.config import Config
from bn_orchestrator.manifest import validate_fragment
from bn_orchestrator.registry import Registry

RENDER = "net-order.render_constant"
CLASSIFY = "net-order.classify_type"
DECODE = "net-order.decode_data"
LIST_RULES = "net-order.list_rules"
TOOL_NAMES = [RENDER, CLASSIFY, DECODE, LIST_RULES]
REQUIREMENTS = {RENDER: BN_ANALYSIS, CLASSIFY: NONE, DECODE: BN_ANALYSIS, LIST_RULES: NONE}

# A Linux sockaddr_in for 10.0.0.5:443, padded to 16 bytes (as test_core_sockaddr.LINUX_IN).
LINUX_IN_HEX = "020001bb0a000005" + "00" * 8
# A sockaddr_in.sin_port field and the sockaddr_in head as a merged (wide) store.
SIN_PORT = {"struct_names": ["sockaddr_in"], "field_name": "sin_port", "field_offset": 2, "field_size": 2}
HEAD_FIELD = {"struct_names": ["sockaddr_in"], "field_name": "sin_family", "field_offset": 0, "field_size": 2}
HEAD_SPAN = {
    "struct_names": ["sockaddr_in"],
    "offset": 0,
    "members": [
        {"name": "sin_family", "offset": 0, "size": 2},
        {"name": "sin_port", "offset": 2, "size": 2, "type_names": ["in_port_t"]},
        {"name": "sin_addr", "offset": 4, "size": 4},
    ],
}


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def code(result) -> str:
    assert result["ok"] is False and result["data"] is None
    return result["error"]["code"]


@pytest.fixture
def registry(tmp_path):
    """A registry of exactly the net-order tools over the real plugin checkout.

    Scoped to this adapter (like test_go_recover's go_registry) rather than Registry.discover, so the test is
    isolated from other adapters. Skips locally when the checkout is missing; fails on CI (BN_ORCH_REQUIRE_PLUGINS).
    The registry still enforces each tool's data_schema on every successful dispatch, so the conformance runs are
    real.
    """
    manager = plugins.PluginManager(PLUGIN_ROOTS)
    if manager.package_dir("net-order") is None:
        message = "plugin checkout not found: net-order (set BN_EXTENSIONS_PATH)"
        if REQUIRE_PLUGINS:
            pytest.fail(message)
        pytest.skip(message)
    config = Config(extension_paths=PLUGIN_ROOTS, allowed_roots=(FIXTURES_DIR, str(tmp_path)), include_timing=False)
    plugins.configure(config.extension_paths)
    return Registry(adapter.TOOLS, config)


# ---------------------------------------------------------------------------
# specs and manifest
# ---------------------------------------------------------------------------


def test_tool_specs_are_valid_and_documented():
    assert [spec.name for spec in adapter.TOOLS] == TOOL_NAMES
    for spec in adapter.TOOLS:
        assert isinstance(spec, ToolSpec) and spec.plugin == "net-order" and len(spec.name) <= 40
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) >= set(spec.data_schema.get("properties", {}))
        assert spec.input_schema["additionalProperties"] is False
        for argument in spec.input_schema["properties"].values():
            assert argument["description"].strip()
        assert spec.requirement == REQUIREMENTS[spec.name]
        assert bool(spec.bn_sources) is (spec.requirement == BN_ANALYSIS)
    assert adapter.PLUGIN_ID == "net-order" and adapter.PACKAGE == plugins.KNOWN_PLUGINS["net-order"]


def test_manifest_fragment_lists_exactly_the_tools():
    path = os.path.join(os.path.dirname(adapter.__file__), "..", "manifest", "net-order.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    fragment = validate_fragment(json.loads(raw.decode("utf-8")), "net-order.json")
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in adapter.TOOLS}
    assert fragment["source"] == {"repo": "y637F9QQ2x/net-order", "ref": "1.0.5"}


def test_missing_plugin_still_lists_the_tools(tmp_path):
    plugins.configure(())
    reg = Registry(adapter.TOOLS, Config(allowed_roots=(str(tmp_path),), include_timing=False))
    arguments = {
        RENDER: {"analysis": {}, "value": 0, "width": 2},
        CLASSIFY: {"type_names": []},
        DECODE: {"analysis": {"bytes_hex": "0000"}},
        LIST_RULES: {},
    }
    for name in TOOL_NAMES:
        assert reg.get(name) is not None
        assert code(reg.dispatch(name, arguments[name])) == "plugin_unavailable", name


# ---------------------------------------------------------------------------
# conformance: representative output validates against each data_schema
# ---------------------------------------------------------------------------


def test_render_constant_conformance(registry):
    data = ok(registry.dispatch(RENDER, {"value": 0xBB01, "width": 2, "analysis": {"field": SIN_PORT}}))
    assert data["rendered"] is True and data["kind"] == "port" and data["composite"] is False
    assert data["text"] == "htons(443)" and data["logical"] == 443
    assert data["pieces"][0] == {"role": "name", "text": "htons", "value": 0, "size": 0}
    assert {"role": "integer", "text": "443", "value": 443, "size": 2} in data["pieces"]


def test_render_ipv4_from_a_typedef(registry):
    data = ok(registry.dispatch(RENDER, {"value": 0x0500000A, "width": 4,
                                         "analysis": {"type_names": ["in_addr_t"]}}))
    assert data["kind"] == "ipv4" and data["text"] == 'inet_addr("10.0.0.5")'
    assert any(piece["role"] == "string" for piece in data["pieces"])


def test_render_nothing_when_no_rule_applies(registry):
    data = ok(registry.dispatch(RENDER, {"value": 0xBB01, "width": 2,
                                         "analysis": {"field": {"struct_names": ["mine"], "field_name": "port"}}}))
    assert data == {"rendered": False, "kind": None, "text": None, "composite": False,
                    "logical": None, "pieces": []}


def test_render_composite_wide_store(registry):
    data = ok(registry.dispatch(RENDER, {"value": 0x5C110002, "width": 4,
                                         "analysis": {"field": HEAD_FIELD, "span": HEAD_SPAN}}))
    assert data["composite"] is True and data["kind"] is None
    assert data["text"] == "AF_INET | htons(4444) << 16" and data["logical"] == 0x5C110002
    assert any(piece["role"] == "operator" for piece in data["pieces"])


def test_render_on_a_big_endian_target(registry):
    data = ok(registry.dispatch(RENDER, {"value": 0x01BB, "width": 2,
                                         "analysis": {"field": SIN_PORT, "host_big_endian": True}}))
    assert data["text"] == "htons(443)"


def test_render_honours_an_address_mark(registry):
    marks = [{"scope": "address", "address": "0x401000", "value": 0x0500000A, "width": 4, "kind": "ipv4"}]
    data = ok(registry.dispatch(RENDER, {"value": 0x0500000A, "width": 4,
                                         "analysis": {"address": "0x401000"}, "marks": marks}))
    assert data["text"] == 'inet_addr("10.0.0.5")' and data["kind"] == "ipv4"


def test_render_plausibility_and_builtin_switch(registry):
    strict = ok(registry.dispatch(RENDER, {"value": 0x0050, "width": 2, "plausibility": "strict",
                                           "analysis": {"field": SIN_PORT}}))
    assert strict["rendered"] is False
    off = ok(registry.dispatch(RENDER, {"value": 0xBB01, "width": 2, "builtin_rules": False,
                                        "analysis": {"field": SIN_PORT}}))
    assert off["rendered"] is False


def test_classify_conformance(registry):
    assert ok(registry.dispatch(CLASSIFY, {"type_names": ["in_port_t"]})) == {"kind": "port",
                                                                              "source": "builtin_type"}
    field = {"struct_names": ["sockaddr_in"], "field_name": "sin_port"}
    assert ok(registry.dispatch(CLASSIFY, {"type_names": [], "field": field})) == {"kind": "port",
                                                                                   "source": "builtin_field"}
    assert ok(registry.dispatch(CLASSIFY, {"type_names": ["whatever"]})) == {"kind": None, "source": "none"}


def test_classify_honours_marks_and_the_builtin_switch(registry):
    off = ok(registry.dispatch(CLASSIFY, {"type_names": ["in_port_t"], "builtin_rules": False}))
    assert off == {"kind": None, "source": "none"}
    type_mark = [{"scope": "type", "name": "my_t", "kind": "net32"}]
    assert ok(registry.dispatch(CLASSIFY, {"type_names": ["my_t"], "marks": type_mark})) == {"kind": "net32",
                                                                                             "source": "type_mark"}
    field = {"struct_names": ["sockaddr_in"], "field_name": "sin_port"}
    host_mark = [{"scope": "field", "struct": "sockaddr_in", "field": "sin_port", "kind": "host"}]
    assert ok(registry.dispatch(CLASSIFY, {"type_names": [], "field": field, "marks": host_mark})) == {
        "kind": "host", "source": "field_mark"}


def test_classify_wildcard_field_mark(registry):
    field = {"struct_names": ["anything"], "field_name": "port"}
    marks = [{"scope": "field", "field": "port", "kind": "port"}]  # no struct: the '*' wildcard
    assert ok(registry.dispatch(CLASSIFY, {"type_names": [], "field": field, "marks": marks})) == {
        "kind": "port", "source": "field_mark"}


def test_decode_conformance(registry):
    data = ok(registry.dispatch(DECODE, {"analysis": {"bytes_hex": LINUX_IN_HEX, "address": "0x404000",
                                                      "platform": "linux-x86_64"}}))
    sock = data["sockaddr"]
    assert sock["family_name"] == "AF_INET" and sock["struct"] == "sockaddr_in"
    assert sock["layout"] == "16-bit family" and sock["port"] == 443 and sock["address"] == "10.0.0.5"
    assert sock["flowinfo"] is None and sock["scope_id"] is None
    assert data["port"] == 512 and data["ipv4"] == "2.0.1.187" and data["ipv6"] is not None
    assert any("AF_INET" in line for line in data["lines"])
    assert data["lines"][0].startswith("Bytes at 0x404000:")


def test_decode_ipv6_sockaddr(registry):
    # a Linux sockaddr_in6 for 2001:db8::1 port 443, flow info and scope id
    hex6 = "0a0001bb00012345" + "20010db8000000000000000000000001" + "03000000"
    data = ok(registry.dispatch(DECODE, {"analysis": {"bytes_hex": hex6, "platform": "linux"}}))
    sock = data["sockaddr"]
    assert sock["struct"] == "sockaddr_in6" and sock["family_name"] == "AF_INET6"
    assert sock["address"] == "2001:db8::1" and sock["port"] == 443
    assert sock["flowinfo"] == 0x12345 and sock["scope_id"] == 3


def test_decode_without_a_sockaddr_and_short_input(registry):
    data = ok(registry.dispatch(DECODE, {"analysis": {"bytes_hex": "01bb0a000005"}}))
    assert data["sockaddr"] is None and data["port"] == 443 and data["ipv4"] == "1.187.10.0"
    assert data["ipv6"] is None
    assert any("No sockaddr" in line for line in data["lines"])
    tiny = ok(registry.dispatch(DECODE, {"analysis": {"bytes_hex": "7f"}}))
    assert tiny["port"] is None and tiny["ipv4"] is None and tiny["ipv6"] is None
    assert any("fewer than 2 bytes" in line for line in tiny["lines"])


def test_list_rules_conformance(registry):
    data = ok(registry.dispatch(LIST_RULES, {}))
    assert data["builtin_rules"] is True
    rules_core = plugins.import_core("net-order", "net_order", "rules")
    kinds_core = plugins.import_core("net-order", "net_order", "kinds")
    assert len(data["field_rules"]) == len(rules_core.BUILTIN_FIELD_RULES)
    assert len(data["type_rules"]) == len(rules_core.BUILTIN_TYPE_RULES)
    assert len(data["kinds"]) == len(kinds_core.KIND_ORDER)
    assert {"struct": "sockaddr_in", "field": "sin_port", "kind": "port"} in data["field_rules"]
    assert {"name": "in_port_t", "kind": "port"} in data["type_rules"]
    assert {"alias": "SOCKADDR_IN", "canonical": "sockaddr_in"} in data["aliases"]
    assert data["markdown"].startswith("# Network Order")


def test_list_rules_switch_and_marks(registry):
    off = ok(registry.dispatch(LIST_RULES, {"builtin_rules": False}))
    assert off["builtin_rules"] is False and "switched off" in off["markdown"]
    assert off["field_rules"]  # the reference list is returned either way
    marked = ok(registry.dispatch(LIST_RULES, {"marks": [{"scope": "type", "name": "myport", "kind": "port"}]}))
    assert "myport" in marked["markdown"]


# ---------------------------------------------------------------------------
# invalid arguments and malformed marks
# ---------------------------------------------------------------------------


def test_schema_rejects_bad_arguments(registry):
    assert code(registry.dispatch(RENDER, {"value": 5, "width": 3, "analysis": {}})) == "invalid_input"
    assert code(registry.dispatch(CLASSIFY, {"type_names": "notalist"})) == "invalid_input"
    assert code(registry.dispatch(DECODE, {"analysis": {"bytes_hex": "0"}})) == "invalid_input"
    assert code(registry.dispatch(DECODE, {"analysis": {"bytes_hex": "zz"}})) == "invalid_input"
    assert code(registry.dispatch(CLASSIFY, {"type_names": [], "marks": [{"scope": "sock", "kind": "port"}]})) == \
        "invalid_input"


def test_malformed_marks_are_input_errors(registry):
    missing_field = [{"scope": "field", "struct": "sockaddr_in", "kind": "port"}]
    assert code(registry.dispatch(CLASSIFY, {"type_names": [], "marks": missing_field})) == "invalid_input"
    missing_name = [{"scope": "type", "kind": "port"}]
    assert code(registry.dispatch(CLASSIFY, {"type_names": [], "marks": missing_name})) == "invalid_input"
    missing_address = [{"scope": "address", "value": 1, "width": 2, "kind": "port"}]
    assert code(registry.dispatch(CLASSIFY, {"type_names": [], "marks": missing_address})) == "invalid_input"
    too_wide = [{"scope": "address", "address": "0x1000", "value": 0x10000, "width": 2, "kind": "port"}]
    assert code(registry.dispatch(CLASSIFY, {"type_names": [], "marks": too_wide})) == "invalid_input"


# ---------------------------------------------------------------------------
# defensive branches: a core function that raises ParseError becomes invalid_input
# ---------------------------------------------------------------------------


def test_render_core_parse_error_becomes_input_error(registry, monkeypatch):
    errors = plugins.import_core("net-order", "net_order", "errors")
    engine = plugins.import_core("net-order", "net_order", "engine")

    def boom(*args, **kwargs):
        raise errors.ParseError("inconsistent context")

    monkeypatch.setattr(engine, "decide", boom)
    result = registry.dispatch(RENDER, {"value": 0xBB01, "width": 2, "analysis": {"field": SIN_PORT}})
    assert code(result) == "invalid_input" and "inconsistent" in result["error"]["message"]


def test_classify_core_parse_error_becomes_input_error(registry, monkeypatch):
    errors = plugins.import_core("net-order", "net_order", "errors")
    rules = plugins.import_core("net-order", "net_order", "rules")

    def boom(*args, **kwargs):
        raise errors.ParseError("bad type name")

    monkeypatch.setattr(rules, "builtin_type_kind", boom)
    assert code(registry.dispatch(CLASSIFY, {"type_names": ["x"]})) == "invalid_input"


def test_decode_core_parse_error_becomes_input_error(registry, monkeypatch):
    errors = plugins.import_core("net-order", "net_order", "errors")
    sockaddr = plugins.import_core("net-order", "net_order", "sockaddr")

    def boom(*args, **kwargs):
        raise errors.ParseError("bad bytes")

    monkeypatch.setattr(sockaddr, "describe_bytes", boom)
    result = registry.dispatch(DECODE, {"analysis": {"bytes_hex": LINUX_IN_HEX}})
    assert code(result) == "invalid_input"


def test_unknown_platform_leaves_the_os_unknown(registry):
    # os_from_platform("plan9") is None: AF_INET6 cannot be pinned, so a plain AF_INET sockaddr still decodes
    data = ok(registry.dispatch(DECODE, {"analysis": {"bytes_hex": LINUX_IN_HEX, "platform": "plan9"}}))
    assert data["sockaddr"]["family_name"] == "AF_INET"
