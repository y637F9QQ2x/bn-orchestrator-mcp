"""go-recover adapter tests (need a go-recover checkout: see conftest.PLUGIN_ROOTS).

The Go executables are bundled below as zlib-compressed, base64-encoded constants.  They are synthetic
(no compiler output, no third-party code) and were generated with the go-recover test builder
``tests/gofixtures.py`` of the plugin repository:

* ``GO_PE``: ``synthetic_go("pe", "1.20", inline=True, extra_types=True).data`` -- a 7680-byte PE32+ Go
  1.26 program with build info, a Go 1.20 pclntab (4 functions, an inlined ``fmt.Println`` in
  ``main.main``), moduledata, 23 type descriptors and one itab.
* ``GO_FAT_MACHO``: ``fat_file([(CPU_AMD64, synthetic_go("macho", "1.20").data),
  (CPU_ARM64, synthetic_go("macho", "1.18", cputype=CPU_ARM64).data)])`` -- a universal Mach-O file
  whose slices are Go 1.26 (amd64) and Go 1.19 (arm64).

Tests that read system binaries are gated behind BN_ORCH_REAL_BINARIES (CI never sets it).
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
import os
import time
import zlib
from types import SimpleNamespace

import pytest
from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REQUIRE_PLUGINS, TINY_PE
from fixtures.builders import build_elf_header
from realbin import requires_real_binaries

from bn_orchestrator import plugins
from bn_orchestrator.adapters import go_recover as adapter
from bn_orchestrator.adapters.base import BN_ANALYSIS, RAW_BYTES, StrictValidator, ToolSpec
from bn_orchestrator.config import Config
from bn_orchestrator.manifest import validate_fragment
from bn_orchestrator.registry import Registry

GO_PE_SHA256 = "d558e8cddb22727fe0ec10f76966fad33bc1e1e2c4be3ef8736acc938661ebcd"
GO_PE = zlib.decompress(base64.b64decode("""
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
A+l8+Ccrnv4G24O80A==
"""))
GO_FAT_MACHO_SHA256 = "fdde6d4e6091f6233ba0b71a1075e81778ddd02c2e481785789eeb0163fe44b3"
GO_FAT_MACHO = zlib.decompress(base64.b64decode("""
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
"""))

IDENTIFY = "go-recover.identify"
SCAN = "go-recover.scan"
BUILDINFO = "go-recover.parse_buildinfo"
FUNCTIONS = "go-recover.list_functions"
TYPES = "go-recover.list_types"
ITABS = "go-recover.list_itabs"
LINES = "go-recover.resolve_lines"
PLAN = "go-recover.resolve_functions"
RAW_TOOLS = (IDENTIFY, SCAN, BUILDINFO, FUNCTIONS, TYPES, ITABS, LINES)
GO_NAMES = ["internal/cpu.Initialize", "runtime.main", "main.main", "main.(*T).String"]
BN_FUNCTIONS = [
    {"address": "0x401000", "name": "sub_401000"},
    {"address": "0x401040", "name": "runtime.main"},
    {"address": 4198560, "name": "my_main"},  # 0x4010a0: a user name
    {"address": "0x500000", "name": "sub_500000"},  # not a Go entry
]


# ---------------------------------------------------------------------------
# fixtures and helpers
# ---------------------------------------------------------------------------


@pytest.fixture
def go_registry(tmp_path):
    """A registry of exactly the go-recover tools over the real plugin checkout (skips without one, fails on CI)."""

    def build(*extra_roots: str, **overrides) -> Registry:
        manager = plugins.PluginManager(PLUGIN_ROOTS)
        if manager.package_dir("go-recover") is None:
            message = "plugin checkout not found: go-recover (set BN_EXTENSIONS_PATH)"
            if REQUIRE_PLUGINS:
                pytest.fail(message)
            pytest.skip(message)
        settings = dict(extension_paths=PLUGIN_ROOTS, allowed_roots=(FIXTURES_DIR, str(tmp_path), *extra_roots),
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
def go_pe(tmp_path) -> str:
    assert hashlib.sha256(GO_PE).hexdigest() == GO_PE_SHA256
    return write(tmp_path, "hello.exe", GO_PE)


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def code(result) -> str:
    assert result["ok"] is False and result["data"] is None
    return result["error"]["code"]


def stand_in_recover(monkeypatch, analyze_file):
    """Replace core.recover.analyze_file (the rest of the core stays real) to reach defensive branches."""
    real_import = plugins.import_core
    real = real_import("go-recover", "go_recover", "recover")

    def fake(plugin_id, pkg, module=""):
        if module == "recover":
            return SimpleNamespace(RecoverOptions=real.RecoverOptions, PARTS=real.PARTS, analyze_file=analyze_file)
        return real_import(plugin_id, pkg, module)

    monkeypatch.setattr(plugins, "import_core", fake)
    return real


# ---------------------------------------------------------------------------
# the specs and the manifest
# ---------------------------------------------------------------------------


def test_tool_specs_are_valid_and_documented():
    names = [spec.name for spec in adapter.TOOLS]
    assert names == list(RAW_TOOLS) + [PLAN]
    for spec in adapter.TOOLS:
        assert isinstance(spec, ToolSpec) and spec.plugin == "go-recover" and len(spec.name) <= 40
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) >= set(spec.data_schema.get("properties", {}))
        assert spec.input_schema["additionalProperties"] is False and "path" in spec.input_schema["required"]
        for argument in spec.input_schema["properties"].values():
            assert argument["description"].strip()
        expected = BN_ANALYSIS if spec.name == PLAN else RAW_BYTES
        assert spec.requirement == expected
        assert bool(spec.bn_sources) is (expected == BN_ANALYSIS)
    assert adapter.PLUGIN_ID == "go-recover" and adapter.PACKAGE == plugins.KNOWN_PLUGINS["go-recover"]


def test_manifest_fragment_lists_exactly_the_tools():
    path = os.path.join(os.path.dirname(adapter.__file__), "..", "manifest", "go-recover.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    fragment = validate_fragment(json.loads(raw.decode("utf-8")), "go-recover.json")
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in adapter.TOOLS}
    assert fragment["source"] == {"repo": "y637F9QQ2x/go-recover", "ref": "1.2.3"}


def test_missing_plugin_still_lists_the_tools(tmp_path):
    plugins.configure(())
    registry = Registry(adapter.TOOLS, Config(allowed_roots=(str(tmp_path),), include_timing=False))
    path = write(tmp_path, "hello.exe", GO_PE)
    for name in RAW_TOOLS:
        arguments = {"path": path, "address": "0x401000"} if name == LINES else {"path": path}
        assert registry.get(name) is not None
        assert code(registry.dispatch(name, arguments)) == "plugin_unavailable", name
    result = registry.dispatch(PLAN, {"path": path, "analysis": {"functions": []}})
    assert code(result) == "plugin_unavailable"


# ---------------------------------------------------------------------------
# raw_bytes tools on the bundled Go program
# ---------------------------------------------------------------------------


def test_identify_a_go_pe(go_registry, go_pe):
    result = go_registry().dispatch(IDENTIFY, {"path": go_pe})
    data = ok(result)
    assert data["is_go"] is True and data["go_version"] == "go1.26.1" and data["go_version_source"] == "build_info"
    assert data["file"] == {
        "name": "hello.exe", "size": 7680, "format": "pe",
        "container": {"format": "pe", "arch": "amd64", "ptrsize": 8, "big_endian": False, "image_base": "0x400000",
                      "entry": "0x401000", "fat_slices": []},
    }
    assert data["pclntab"] == {"address": "0x404000", "version": "1.20", "go_releases": "go1.20+", "ptrsize": 8,
                               "big_endian": False, "quantum": 1, "nfunc": 4, "magic_ok": True}
    assert data["moduledata"] == {"address": "0x408270", "layout": "go1.26"}
    assert data["text_start"] == "0x401000" and data["text_start_source"] == "moduledata"
    assert data["buildinfo"] == {"address": "0x408000", "main_package": "example.com/hello/cmd/hello",
                                 "main_module": "example.com/hello", "main_version": "v1.2.3", "dependencies": 2,
                                 "settings": 7}
    assert data["embedded_pclntabs"] == [] and result["warnings"] == []
    assert result["meta"]["inputs"][0]["sha256"] == GO_PE_SHA256 and result["meta"]["bytes_read"] == 7680


def test_scan_summarizes_everything(go_registry, go_pe):
    data = ok(go_registry().dispatch(SCAN, {"path": go_pe}))
    assert data["is_go"] is True
    assert data["functions"] == {"decoded": True, "count": 4, "noreturn": 0}
    assert data["packages"] == [{"package": "main", "functions": 2}, {"package": "internal/cpu", "functions": 1},
                                {"package": "runtime", "functions": 1}]
    types = data["types"]
    assert types["decoded"] is True and types["count"] == 23 and types["named_structs"] == 4
    assert types["named_interfaces"] == 1 and types["with_methods"] == 2 and types["from_scan"] == 7
    assert types["by_kind"]["struct"] == 4 and types["by_kind"]["unsafe_pointer"] == 1
    assert data["itabs"] == {"decoded": True, "count": 1}
    assert data["text_sections"] == [] and data["not_decoded"] == {}


def test_scan_without_types_says_why(go_registry, go_pe):
    data = ok(go_registry().dispatch(SCAN, {"path": go_pe, "types": False}))
    assert data["types"]["decoded"] is False and data["types"]["count"] is None
    assert data["itabs"] == {"decoded": False, "count": None}
    assert data["not_decoded"] == {"itabs": "not requested (types=false)", "types": "not requested (types=false)"}
    assert data["functions"]["count"] == 4


def test_scan_reports_the_type_cap(go_registry, go_pe):
    result = go_registry().dispatch(SCAN, {"path": go_pe, "max_types": 1})
    assert result["meta"]["truncated"] is True
    assert any("max_types=1" in warning for warning in result["warnings"])
    assert any("(argument max_types)" in warning for warning in result["warnings"])


def test_parse_buildinfo(go_registry, go_pe):
    result = go_registry().dispatch(BUILDINFO, {"path": go_pe, "limit": 1})
    data = ok(result)
    assert data["found"] is True and data["format"] == "inline" and data["address"] == "0x408000"
    assert data["main_package"] == "example.com/hello/cmd/hello"
    assert data["main_module"] == {"path": "example.com/hello", "version": "v1.2.3",
                                   "sum": "h1:abcdefabcdefabcdefabcdefabcdefabcdefabcdefa=", "replace": None}
    assert {"key": "-ldflags", "value": "-s -w"} in data["settings"] and len(data["settings"]) == 7
    page = data["dependencies"]
    assert page["total"] == 2 and page["returned"] == 1 and page["next_offset"] == 1
    assert page["items"][0] == {"path": "golang.org/x/text", "version": "v0.14.0",
                                "sum": "h1:ScX5w1eTa3QqT8oi6+ziP7dTV1S2+ALU0bI+0zXKWiQ=", "replace": None}
    assert result["meta"]["truncated"] is True
    second = ok(go_registry().dispatch(BUILDINFO, {"path": go_pe, "offset": 1}))["dependencies"]["items"][0]
    assert second["path"] == "github.com/old/mod" and second["sum"] is None
    assert second["replace"]["path"] == "github.com/new/mod" and second["replace"]["version"] == "v1.1.0"


def test_parse_buildinfo_without_its_header(go_registry, tmp_path):
    # the header magic is gone (a stripped or tampered binary); the framed module info is still found
    path = write(tmp_path, "nohdr.exe", GO_PE.replace(b"\xff Go buildinf:", bytes(14)))
    result = go_registry().dispatch(BUILDINFO, {"path": path})
    data = ok(result)
    assert data["found"] is True and data["format"] == "without_header" and data["address"] is None
    assert data["main_package"] == "example.com/hello/cmd/hello" and data["dependencies"]["total"] == 2
    assert data["go_version"] is None
    assert any("recovered from its framing" in warning for warning in result["warnings"])


def test_list_functions(go_registry, go_pe):
    registry = go_registry()
    result = registry.dispatch(FUNCTIONS, {"path": go_pe, "limit": 3})
    data = ok(result)
    page = data["functions"]
    assert [item["name"] for item in page["items"]] == GO_NAMES[:3] and page["total"] == 4
    assert page["items"][2] == {"address": "0x4010a0", "end": "0x4010e0", "size": 64, "name": "main.main",
                                "package": "main", "file": "/tmp/hello.go", "line": 3, "noreturn": False}
    assert result["meta"]["truncated"] is True and data["text_start"] == "0x401000"
    filtered = ok(registry.dispatch(FUNCTIONS, {"path": go_pe, "package": "main"}))["functions"]
    assert [item["name"] for item in filtered["items"]] == ["main.main", "main.(*T).String"]
    named = ok(registry.dispatch(FUNCTIONS, {"path": go_pe, "name_contains": "String"}))["functions"]
    assert [item["address"] for item in named["items"]] == ["0x4010e0"]
    fast = registry.dispatch(FUNCTIONS, {"path": go_pe, "positions": False})
    assert all(item["file"] is None and item["line"] is None for item in ok(fast)["functions"]["items"])
    assert any("positions=false" in warning for warning in fast["warnings"])


def test_list_types(go_registry, go_pe):
    registry = go_registry()
    data = ok(registry.dispatch(TYPES, {"path": go_pe, "kind": "struct", "named_only": True}))
    assert data["recovered"] is True and data["total_recovered"] == 23
    items = {item["name"]: item for item in data["types"]["items"]}
    assert set(items) == {"main.Point", "main.Node", "main.Hidden", "main.Ref"}
    point = items["main.Point"]
    assert point["kind"] == "struct" and point["size"] == 56 and point["pkg_path"] == "main"
    assert point["fields_total"] == 5 and point["fields"][2] == {
        "name": "Name", "offset": 16, "type": "0x402138", "type_name": "string", "embedded": False,
        "tag": 'json:"name"'}
    assert point["methods"] == [{"name": "String", "type": None, "ifn": "0x401100", "tfn": "0x401120"},
                                {"name": "scale", "type": None, "ifn": None, "tfn": "0x401140"}]
    node = items["main.Node"]
    assert {"name": "Point", "embedded": True, "type_name": "main.Point"}.items() <= node["fields"][2].items()
    interfaces = ok(registry.dispatch(TYPES, {"path": go_pe, "kind": "interface"}))["types"]["items"]
    stringer = next(item for item in interfaces if item["name"] == "main.Stringer")
    assert stringer["imethods"] == ["String"] and stringer["imethods_total"] == 1
    pointer = ok(registry.dispatch(TYPES, {"path": go_pe, "name_contains": "*main.Point"}))["types"]["items"]
    assert pointer[0]["elem_name"] == "main.Point" and pointer[0]["elem"] == "0x402538"


def test_list_types_cuts_member_lists(go_registry, go_pe, monkeypatch):
    registry = go_registry()
    monkeypatch.setattr(adapter, "MAX_MEMBERS", 1)
    result = registry.dispatch(TYPES, {"path": go_pe, "name_contains": "main.Point", "kind": "struct"})
    point = ok(result)["types"]["items"][0]
    assert len(point["fields"]) == 1 and point["fields_total"] == 5 and len(point["methods"]) == 1
    assert result["meta"]["truncated"] is True and any("*_total" in item for item in result["warnings"])


def test_list_types_reports_the_type_cap(go_registry, go_pe):
    result = go_registry().dispatch(TYPES, {"path": go_pe, "max_types": 2, "scan_types": False})
    assert ok(result)["total_recovered"] == 2 and result["meta"]["truncated"] is True
    assert any("max_types=2" in warning for warning in result["warnings"])


def test_list_itabs(go_registry, go_pe):
    data = ok(go_registry().dispatch(ITABS, {"path": go_pe}))
    assert data["total_recovered"] == 1
    assert data["itabs"]["items"] == [{"address": "0x4029c0", "type": "0x402640", "type_name": "*main.Point",
                                       "interface": "0x402368", "interface_name": "main.Stringer",
                                       "hash": "0x1234abcd", "methods_total": 1, "methods": ["0x4010e0"]}]


def test_resolve_lines_names_inlined_calls(go_registry, go_pe):
    result = go_registry().dispatch(LINES, {"path": go_pe, "address": "0x4010c4"})
    data = ok(result)
    assert data["function"] == {"address": "0x4010a0", "end": "0x4010e0", "name": "main.main"}
    assert data["at_address"] == {"start": "0x4010c0", "end": "0x4010d0", "file": "/tmp/hello.go", "line": 4,
                                  "inlined": ["fmt.Println"],
                                  "comment": "[go-recover] /tmp/hello.go:4 (inlined fmt.Println)"}
    assert [item["line"] for item in data["ranges"]["items"]] == [3, 4, 5]
    paged = ok(go_registry().dispatch(LINES, {"path": go_pe, "address": 0x4010A0, "limit": 1}))
    assert paged["ranges"]["returned"] == 1 and paged["ranges"]["next_offset"] == 1


def test_resolve_lines_outside_every_function(go_registry, go_pe):
    result = go_registry().dispatch(LINES, {"path": go_pe, "address": "0x10"})
    assert code(result) == "invalid_input" and "not inside any function" in result["error"]["message"]


# ---------------------------------------------------------------------------
# the bn_analysis tool
# ---------------------------------------------------------------------------


def test_resolve_functions_plans_like_the_plugin(go_registry, go_pe):
    result = go_registry().dispatch(PLAN, {"path": go_pe, "analysis": {"functions": BN_FUNCTIONS}})
    data = ok(result)
    assert data["summary"] == {"create": 1, "rename": 1, "unchanged": 1, "keep": 1, "go_functions": 4,
                               "supplied_functions": 4, "noreturn": 0, "supplied_not_in_pclntab": 1}
    plan = {item["address"]: item for item in data["plan"]["items"]}
    assert plan["0x401000"] == {"address": "0x401000", "go_name": "internal/cpu.Initialize",
                                "symbol": "internal/cpu.Initialize", "current_name": "sub_401000",
                                "action": "rename", "comment": "[go-recover] /go/src/internal/cpu/cpu.go:54",
                                "noreturn": False}
    assert plan["0x401040"]["action"] == "unchanged" and plan["0x4010a0"]["action"] == "keep"
    assert plan["0x4010e0"]["action"] == "create" and plan["0x4010e0"]["current_name"] is None
    assert result["meta"]["analysis_source"] == "caller_supplied" and result["warnings"] == []


def test_resolve_functions_filters_and_respects_user_names(go_registry, go_pe):
    functions = [{"address": "0x401000", "name": "sub_401000", "auto": False}]
    data = ok(go_registry().dispatch(PLAN, {"path": go_pe, "analysis": {"functions": functions},
                                            "actions": ["keep", "rename"]}))
    assert [(item["address"], item["action"]) for item in data["plan"]["items"]] == [("0x401000", "keep")]
    assert data["summary"]["create"] == 3


def test_resolve_functions_warns_about_rebased_or_missing_data(go_registry, go_pe):
    registry = go_registry()
    rebased = [{"address": hex(0x10000000 + 0x401000 + 0x40 * i), "name": f"sub_{i}"} for i in range(4)]
    result = registry.dispatch(PLAN, {"path": go_pe, "analysis": {"functions": rebased}})
    assert ok(result)["summary"]["create"] == 4
    assert any("another base than the file" in warning for warning in result["warnings"])
    empty = registry.dispatch(PLAN, {"path": go_pe, "analysis": {"functions": []}})
    assert ok(empty)["summary"]["supplied_functions"] == 0
    assert any("no Binary Ninja functions were supplied" in warning for warning in empty["warnings"])


def test_resolve_functions_rejects_bad_analysis(go_registry, go_pe):
    registry = go_registry()
    twice = [{"address": "0x401000", "name": "a"}, {"address": 4198400, "name": "b"}]
    result = registry.dispatch(PLAN, {"path": go_pe, "analysis": {"functions": twice}})
    assert code(result) == "invalid_input" and "$.analysis.functions[1]" in result["error"]["message"]
    malformed = registry.dispatch(PLAN, {"path": go_pe, "analysis": {"functions": [{"address": "0x401000"}]}})
    assert code(malformed) == "invalid_input" and "$.analysis.functions[0]" in malformed["error"]["message"]
    extra = registry.dispatch(PLAN, {"path": go_pe, "analysis": {"functions": [], "xrefs": []}})
    assert code(extra) == "invalid_input"


def test_resolve_functions_needs_a_go_file(go_registry):
    result = go_registry().dispatch(PLAN, {"path": TINY_PE, "analysis": {"functions": BN_FUNCTIONS}})
    assert code(result) == "unsupported_binary"


# ---------------------------------------------------------------------------
# empty, truncated, garbage and other-format inputs
# ---------------------------------------------------------------------------


def arguments_for(name: str, path: str) -> dict:
    return {"path": path, "address": "0x401000"} if name == LINES else {"path": path}


@pytest.mark.parametrize("name", RAW_TOOLS + (PLAN,))
def test_empty_file_is_unsupported(go_registry, tmp_path, name):
    path = write(tmp_path, "empty.bin", b"")
    arguments = {"path": path, "analysis": {"functions": []}} if name == PLAN else arguments_for(name, path)
    result = go_registry().dispatch(name, arguments)
    assert code(result) == "unsupported_binary" and "is empty" in result["error"]["message"]


def test_non_go_pe_is_an_honest_negative(go_registry):
    registry = go_registry()
    result = registry.dispatch(IDENTIFY, {"path": TINY_PE})
    data = ok(result)
    assert data["is_go"] is False and data["pclntab"] is None and data["buildinfo"] is None
    assert data["file"]["container"]["format"] == "pe"
    assert any("does not look like a Go binary" in warning for warning in result["warnings"])
    scan = ok(registry.dispatch(SCAN, {"path": TINY_PE}))
    assert scan["functions"] == {"decoded": False, "count": None, "noreturn": None}
    assert scan["not_decoded"] == {"buildinfo": "no build info found", "functions": "no pclntab found",
                                   "itabs": "no pclntab found", "types": "no pclntab found"}
    info = registry.dispatch(BUILDINFO, {"path": TINY_PE})
    assert ok(info)["found"] is False and ok(info)["main_module"] is None
    assert any("no Go build info" in warning for warning in info["warnings"])
    for name in (FUNCTIONS, TYPES, ITABS, LINES):
        refused = registry.dispatch(name, arguments_for(name, TINY_PE))
        assert code(refused) == "unsupported_binary" and "no Go pclntab" in refused["error"]["message"], name


def broken_pe() -> bytes:
    """The bundled Go PE with an unknown optional header magic: a PE signature, but headers nobody can parse."""
    data = bytearray(GO_PE)
    e_lfanew = int.from_bytes(data[0x3C:0x40], "little")
    data[e_lfanew + 24:e_lfanew + 26] = b"4"
    return bytes(data)


@pytest.mark.parametrize(
    "content, fragment",
    [
        (bytes(range(256)) * 16, "is not an ELF, PE or Mach-O executable"),
        (b"MZ" + bytes(62), "is not an ELF, PE or Mach-O executable"),
        (broken_pe(), "its pe headers could not be parsed (unknown PE optional header magic 0x1234"),
    ],
)
def test_garbage_and_broken_headers_degrade_gracefully(go_registry, tmp_path, content, fragment):
    registry = go_registry()
    path = write(tmp_path, "garbage.bin", content)
    result = registry.dispatch(IDENTIFY, {"path": path})
    data = ok(result)
    assert data["file"]["container"] is None
    assert any(fragment in warning and "addresses are file offsets" in warning for warning in result["warnings"])
    if content[:2] == b"MZ" and len(content) > 64:
        # the Go tables are still found by their magic, at file offsets instead of virtual addresses
        assert data["is_go"] is True and data["pclntab"]["address"] == "0x1000"
    else:
        assert data["is_go"] is False
        assert code(registry.dispatch(FUNCTIONS, {"path": path})) == "unsupported_binary"


def test_header_only_elf_is_not_go(go_registry, tmp_path):
    path = write(tmp_path, "header.elf", build_elf_header())
    result = go_registry().dispatch(IDENTIFY, {"path": path})
    data = ok(result)
    assert data["is_go"] is False and data["file"]["container"]["format"] == "elf"
    assert data["file"]["container"]["entry"] is None and data["file"]["format"] == "elf"


def test_truncated_go_file(go_registry, tmp_path):
    registry = go_registry()
    # cut inside the pclntab: data, moduledata and build info are gone; the surviving table entries are decoded
    path = write(tmp_path, "cut.exe", GO_PE[:0x1200])
    data = ok(registry.dispatch(IDENTIFY, {"path": path}))
    assert data["is_go"] is True and data["buildinfo"] is None and data["moduledata"] is None
    result = registry.dispatch(FUNCTIONS, {"path": path})
    assert ok(result)["functions"]["total"] == 3
    assert any("invalid and were skipped" in warning for warning in result["warnings"])
    assert ok(registry.dispatch(TYPES, {"path": path}))["recovered"] is False
    assert ok(registry.dispatch(BUILDINFO, {"path": path}))["found"] is False
    # cut before the pclntab: nothing Go is left
    path = write(tmp_path, "cut2.exe", GO_PE[:0x1000])
    assert ok(registry.dispatch(IDENTIFY, {"path": path}))["is_go"] is False
    for name in (FUNCTIONS, TYPES, LINES):
        assert code(registry.dispatch(name, arguments_for(name, path))) == "unsupported_binary", name


def test_raw_pclntab_dump_is_analysed_at_address_zero(go_registry, tmp_path):
    # the pclntab section on its own (as a debugger or a carving tool would dump it)
    path = write(tmp_path, "pclntab.bin", GO_PE[0x1000:0x1800])
    result = go_registry().dispatch(FUNCTIONS, {"path": path})
    data = ok(result)
    assert data["pclntab"]["address"] == "0x0" and data["functions"]["total"] == 4
    assert [item["name"] for item in data["functions"]["items"]] == GO_NAMES
    assert any("raw bytes mapped at address 0" in warning for warning in result["warnings"])


def test_raw_buildinfo_dump_reports_address_zero(go_registry, tmp_path):
    # the .go.buildinfo section on its own: the header sits at address 0, which is a real location, not "none"
    path = write(tmp_path, "buildinfo.bin", GO_PE[GO_PE.index(b"\xff Go buildinf:"):])
    registry = go_registry()
    result = registry.dispatch(BUILDINFO, {"path": path})
    data = ok(result)
    assert data["found"] is True and data["address"] == "0x0" and data["format"] == "inline"
    assert data["main_package"] == "example.com/hello/cmd/hello"
    assert any("raw bytes mapped at address 0" in warning for warning in result["warnings"])
    buildinfo = ok(registry.dispatch(IDENTIFY, {"path": path}))["buildinfo"]
    assert buildinfo["address"] == "0x0" and buildinfo["main_package"] == "example.com/hello/cmd/hello"


# ---------------------------------------------------------------------------
# fat Mach-O slices
# ---------------------------------------------------------------------------


def test_fat_macho_slices(go_registry, tmp_path):
    assert hashlib.sha256(GO_FAT_MACHO).hexdigest() == GO_FAT_MACHO_SHA256
    registry = go_registry()
    path = write(tmp_path, "universal", GO_FAT_MACHO)
    first = registry.dispatch(IDENTIFY, {"path": path})
    data = ok(first)
    assert data["file"]["container"]["arch"] == "amd64" and data["go_version"] == "go1.26.1"
    assert data["file"]["container"]["fat_slices"] == ["amd64", "arm64"] and data["file"]["format"] == "macho_fat"
    assert any("its first slice (amd64)" in warning for warning in first["warnings"])
    arm = ok(registry.dispatch(IDENTIFY, {"path": path, "arch": "arm64"}))
    assert arm["file"]["container"]["arch"] == "arm64" and arm["go_version"] == "go1.19.13"
    assert arm["pclntab"]["version"] == "1.18"
    missing = registry.dispatch(IDENTIFY, {"path": path, "arch": "riscv64"})
    assert code(missing) == "invalid_input" and "its slices are: amd64, arm64" in missing["error"]["message"]


def test_a_malformed_fat_header_is_analysed_as_raw_bytes(go_registry, tmp_path):
    path = write(tmp_path, "fat.bin", bytes.fromhex("cafebabe7fffffff") + bytes(120))
    registry = go_registry()
    result = registry.dispatch(IDENTIFY, {"path": path, "arch": "arm64"})
    assert ok(result)["is_go"] is False and ok(result)["file"]["container"] is None
    assert any("arch=arm64 was ignored" in warning for warning in result["warnings"])
    assert any("raw bytes mapped at address 0" in warning for warning in result["warnings"])


def test_arch_is_ignored_for_thin_files(go_registry, go_pe):
    result = go_registry().dispatch(IDENTIFY, {"path": go_pe, "arch": "arm64"})
    assert ok(result)["is_go"] is True
    assert any("arch=arm64 was ignored" in warning for warning in result["warnings"])


def test_bad_arguments_are_rejected_by_the_schema(go_registry, go_pe):
    registry = go_registry()
    assert code(registry.dispatch(IDENTIFY, {"path": go_pe, "arch": "ARM 64"})) == "invalid_input"
    assert code(registry.dispatch(TYPES, {"path": go_pe, "kind": "Struct"})) == "invalid_input"
    assert code(registry.dispatch(LINES, {"path": go_pe})) == "invalid_input"
    assert code(registry.dispatch(FUNCTIONS, {"path": go_pe, "limit": 0})) == "invalid_input"


# ---------------------------------------------------------------------------
# defensive branches (stand-in core)
# ---------------------------------------------------------------------------


def test_core_cancellation_becomes_a_timeout(go_registry, go_pe, monkeypatch):
    registry = go_registry()
    errors = plugins.import_core("go-recover", "go_recover", "errors")

    def analyze_file(data, *, options, should_cancel, arch):
        while not should_cancel():
            time.sleep(0.01)
        raise errors.AnalysisCancelled("analysis cancelled")

    stand_in_recover(monkeypatch, analyze_file)
    result = registry.dispatch(SCAN, {"path": go_pe}, deadline=time.monotonic() + 0.3)
    assert code(result) == "timeout"


def test_a_core_parse_error_becomes_analysis_failed(go_registry, go_pe, monkeypatch):
    registry = go_registry()
    errors = plugins.import_core("go-recover", "go_recover", "errors")

    def analyze_file(data, **kwargs):
        raise errors.ParseError("truncated moduledata", 0x40)

    stand_in_recover(monkeypatch, analyze_file)
    result = registry.dispatch(IDENTIFY, {"path": go_pe})
    assert code(result) == "analysis_failed" and "truncated moduledata (at 0x40)" in result["error"]["message"]


def test_an_unreadable_pclntab_is_analysis_failed(go_registry, go_pe, monkeypatch):
    registry = go_registry()

    def analyze_file(data, **kwargs):
        meta = real.analyze_file(data, **kwargs)
        return dataclasses.replace(meta, pclntab=None, functions=(),
                                   warnings=("pclntab at 0x404000 is unreadable: bad functab",))

    real = stand_in_recover(monkeypatch, analyze_file)
    result = registry.dispatch(FUNCTIONS, {"path": go_pe})
    assert code(result) == "analysis_failed" and "bad functab" in result["error"]["message"]
    scan = ok(registry.dispatch(SCAN, {"path": go_pe}))
    assert scan["functions"]["decoded"] is False
    assert scan["not_decoded"]["functions"] == "the pclntab at 0x404000 is unreadable"


def test_missing_moduledata_is_an_honest_empty_type_list(go_registry, go_pe, monkeypatch):
    registry = go_registry()

    def analyze_file(data, **kwargs):
        meta = real.analyze_file(data, **kwargs)
        return dataclasses.replace(meta, moduledata=None, types=(), itabs=())

    real = stand_in_recover(monkeypatch, analyze_file)
    for name, key in ((TYPES, "types"), (ITABS, "itabs")):
        result = registry.dispatch(name, {"path": go_pe})
        data = ok(result)
        assert data["recovered"] is False and data["moduledata"] is None and data[key]["total"] == 0
        assert any("not proof that the program has none" in warning for warning in result["warnings"])
    scan = ok(registry.dispatch(SCAN, {"path": go_pe}))
    assert scan["not_decoded"]["types"] == "runtime.firstmoduledata not found"


def test_corrupt_64_bit_sizes_become_null(go_registry, go_pe, monkeypatch):
    # a damaged descriptor can hold any uintptr; JSON integers above 2**53-1 are refused by the envelope
    registry = go_registry()
    huge = 0xFFFFFFFFFFFFFF00

    def analyze_file(data, **kwargs):
        meta = real.analyze_file(data, **kwargs)
        types = []
        for t in meta.types:
            if t.name == "main.Point":
                fields = tuple(dataclasses.replace(f, offset=huge) for f in t.fields)
                t = dataclasses.replace(t, size=huge, length=huge, fields=fields)
            types.append(t)
        functions = tuple(dataclasses.replace(f, end=f.address + huge) if f.name == "main.main" else f
                          for f in meta.functions)
        return dataclasses.replace(meta, types=tuple(types), functions=functions)

    real = stand_in_recover(monkeypatch, analyze_file)
    result = registry.dispatch(TYPES, {"path": go_pe, "name_contains": "main.Point", "kind": "struct"})
    point = ok(result)["types"]["items"][0]
    assert point["size"] is None and point["length"] is None
    assert all(field["offset"] is None for field in point["fields"])
    result = registry.dispatch(FUNCTIONS, {"path": go_pe, "name_contains": "main.main"})
    item = ok(result)["functions"]["items"][0]
    assert item["size"] is None and item["end"] == hex((0x4010A0 + huge) & ((1 << 64) - 1))
    assert any("modulo 2**64" in warning for warning in result["warnings"])


def test_an_image_base_near_2_64_is_decoded_and_shown_modulo_2_64(go_registry, tmp_path):
    # PE32+ ImageBase (optional header + 24) set so that every mapped address overflows 64 bits.  The core
    # (go-recover 1.2.2) no longer trips over it: nothing tries to pack such an address into a pointer, the
    # pclntab and build info are decoded, and runtime.firstmoduledata is honestly not found (no 8-byte pointer
    # can hold the table's address).  Every address is shown modulo 2**64, with the warning that says so.
    data = bytearray(GO_PE)
    e_lfanew = int.from_bytes(data[0x3C:0x40], "little")
    data[e_lfanew + 24 + 24:e_lfanew + 24 + 32] = (0xFFFFFFFFFFFFFF00).to_bytes(8, "little")
    path = write(tmp_path, "wrap.exe", bytes(data))
    registry = go_registry()
    container = {"format": "pe", "arch": "amd64", "ptrsize": 8, "big_endian": False,
                 "image_base": "0xffffffffffffff00", "entry": "0xf00", "fat_slices": []}
    pclntab = {"address": "0x3f00", "version": "1.20", "go_releases": "go1.20+", "ptrsize": 8,
               "big_endian": False, "quantum": 1, "nfunc": 4, "magic_ok": True}
    entries = ["0xf00", "0xf40", "0xfa0", "0xfe0"]
    no_moduledata = "runtime.firstmoduledata not found"

    def wrapped(result, *, moduledata_warning=True):
        assert any("modulo 2**64" in warning for warning in result["warnings"])
        assert any(no_moduledata in warning for warning in result["warnings"]) is moduledata_warning
        data = ok(result)
        assert data["file"] == {"name": "wrap.exe", "size": 7680, "format": "pe", "container": container}
        return data

    identity = wrapped(registry.dispatch(IDENTIFY, {"path": path}))
    assert identity["is_go"] is True and identity["go_version"] == "go1.26.1"
    assert identity["go_version_source"] == "build_info" and identity["pclntab"] == pclntab
    assert identity["moduledata"] is None and identity["embedded_pclntabs"] == []
    assert identity["text_start"] == "0xf00" and identity["text_start_source"] == "text_section"
    assert identity["buildinfo"] == {"address": "0x7f00", "main_package": "example.com/hello/cmd/hello",
                                     "main_module": "example.com/hello", "main_version": "v1.2.3",
                                     "dependencies": 2, "settings": 7}

    scan = wrapped(registry.dispatch(SCAN, {"path": path}))
    assert scan["functions"] == {"decoded": True, "count": 4, "noreturn": 0}
    assert scan["types"]["decoded"] is False and scan["types"]["count"] is None and scan["types"]["by_kind"] == {}
    assert scan["itabs"] == {"decoded": False, "count": None}
    assert scan["not_decoded"] == {"itabs": no_moduledata, "types": no_moduledata}

    info = wrapped(registry.dispatch(BUILDINFO, {"path": path}), moduledata_warning=False)
    assert info["found"] is True and info["address"] == "0x7f00" and info["format"] == "inline"
    assert info["main_package"] == "example.com/hello/cmd/hello" and info["dependencies"]["total"] == 2

    functions = wrapped(registry.dispatch(FUNCTIONS, {"path": path}))
    assert functions["pclntab"] == pclntab and functions["text_start"] == "0xf00"
    assert [(item["address"], item["name"]) for item in functions["functions"]["items"]] == list(zip(entries,
                                                                                                    GO_NAMES))
    assert functions["functions"]["items"][2] == {"address": "0xfa0", "end": "0xfe0", "size": 64,
                                                  "name": "main.main", "package": "main", "file": "/tmp/hello.go",
                                                  "line": 3, "noreturn": False}

    for name, key in ((TYPES, "types"), (ITABS, "itabs")):
        result = registry.dispatch(name, {"path": path})
        listed = wrapped(result)
        assert listed["recovered"] is False and listed["moduledata"] is None
        assert listed["total_recovered"] == 0 and listed[key]["total"] == 0
        assert any("not proof that the program has none" in warning for warning in result["warnings"])

    # an address in the shown (wrapped) form finds the function the listing shows there; the core then refuses
    # its line table, whose pcs run past 2**64, and says so (an honest failure naming the function)
    lines = registry.dispatch(LINES, {"path": path, "address": "0xfc4"})
    assert code(lines) == "analysis_failed"
    assert lines["error"]["message"] == ("the line table of main.main in wrap.exe is unreadable: pc-value table "
                                         "runs past the 64-bit address space (at 0x110)")
    # the preferred-base address of the unmodified file is not inside any function of this one
    outside = registry.dispatch(LINES, {"path": path, "address": "0x401000"})
    assert code(outside) == "invalid_input" and "not inside any function" in outside["error"]["message"]

    supplied = [{"address": "0xfa0", "name": "sub_fa0"}, {"address": "0x401000", "name": "sub_401000"}]
    plan = wrapped(registry.dispatch(PLAN, {"path": path, "analysis": {"functions": supplied}}))
    assert plan["pclntab"] == pclntab
    assert plan["summary"] == {"create": 3, "rename": 1, "unchanged": 0, "keep": 0, "go_functions": 4,
                               "supplied_functions": 2, "noreturn": 0, "supplied_not_in_pclntab": 1}
    assert [(item["address"], item["action"]) for item in plan["plan"]["items"]] == [
        ("0xf00", "create"), ("0xf40", "create"), ("0xfa0", "rename"), ("0xfe0", "create")]
    assert plan["plan"]["items"][2]["current_name"] == "sub_fa0" and plan["plan"]["items"][2]["symbol"] == "main.main"


@pytest.mark.parametrize("where", ["container", "analysis", "lines"])
def test_unexpected_core_exceptions_become_analysis_failed(go_registry, go_pe, monkeypatch, where):
    registry = go_registry()
    real_import = plugins.import_core

    def fake(plugin_id, pkg, module=""):
        real = real_import(plugin_id, pkg, module)
        if where == "container" and module == "binfmt":
            def parse_container(data, arch=None):
                raise OverflowError("int too big to convert")
            return SimpleNamespace(fat_architectures=real.fat_architectures, parse_container=parse_container)
        if where == "analysis" and module == "recover":
            def analyze_file(data, **kwargs):
                raise IndexError("index out of range")
            return SimpleNamespace(RecoverOptions=real.RecoverOptions, PARTS=real.PARTS, analyze_file=analyze_file)
        if where == "lines" and module == "recover":
            def analyze_file(data, **kwargs):
                meta = real.analyze_file(data, **kwargs)
                table = SimpleNamespace(find=meta.pclntab.find, source_ranges=lambda entry: 1 // 0)
                return dataclasses.replace(meta, pclntab=table)
            return SimpleNamespace(RecoverOptions=real.RecoverOptions, PARTS=real.PARTS, analyze_file=analyze_file)
        return real

    monkeypatch.setattr(plugins, "import_core", fake)
    if where == "lines":
        result = registry.dispatch(LINES, {"path": go_pe, "address": "0x4010a0"})
    else:
        result = registry.dispatch(IDENTIFY, {"path": go_pe})
    assert code(result) == "analysis_failed" and "core failed on it" in result["error"]["message"]


@pytest.mark.parametrize("ranges", [None, []])
def test_line_table_problems(go_registry, go_pe, monkeypatch, ranges):
    registry = go_registry()
    errors = plugins.import_core("go-recover", "go_recover", "errors")

    class Table:
        """The real pclntab, with a line table that is unreadable (None) or empty."""

        def __init__(self, table):
            self.table = table

        def find(self, pc):
            return self.table.find(pc)

        def source_ranges(self, entry):
            if ranges is None:
                raise errors.ParseError("pcvalue table overruns the pctab", 0x99)
            return ranges

    def analyze_file(data, **kwargs):
        meta = real.analyze_file(data, **kwargs)
        return dataclasses.replace(meta, pclntab=Table(meta.pclntab))

    real = stand_in_recover(monkeypatch, analyze_file)
    result = registry.dispatch(LINES, {"path": go_pe, "address": "0x4010a0"})
    if ranges is None:
        assert code(result) == "analysis_failed" and "line table of main.main" in result["error"]["message"]
    else:
        assert ok(result)["at_address"] is None and ok(result)["ranges"]["total"] == 0
        assert any("no source lines" in warning for warning in result["warnings"])


# ---------------------------------------------------------------------------
# real system binaries (opt-in: BN_ORCH_REAL_BINARIES=1)
# ---------------------------------------------------------------------------

SYSTEM32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")


@requires_real_binaries
@pytest.mark.real_binaries
@pytest.mark.parametrize("name", ["notepad.exe", "cmd.exe"])
def test_windows_binaries_are_not_go(go_registry, name):
    path = os.path.join(SYSTEM32, name)
    if not os.path.isfile(path):
        pytest.skip(f"{path} does not exist on this machine")
    registry = go_registry(SYSTEM32)
    data = ok(registry.dispatch(IDENTIFY, {"path": path}))
    assert data["is_go"] is False and data["pclntab"] is None and data["buildinfo"] is None
    container = data["file"]["container"]
    assert container["format"] == "pe" and container["ptrsize"] in (4, 8) and container["entry"] is not None
    assert ok(registry.dispatch(BUILDINFO, {"path": path}))["found"] is False
    for tool in (FUNCTIONS, TYPES, LINES):
        assert code(registry.dispatch(tool, arguments_for(tool, path))) == "unsupported_binary"
    plan = registry.dispatch(PLAN, {"path": path, "analysis": {"functions": [{"address": "0x1000", "name": "x"}]}})
    assert code(plan) == "unsupported_binary"
