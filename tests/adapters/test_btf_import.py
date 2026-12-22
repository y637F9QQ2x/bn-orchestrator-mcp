"""btf-import adapter tests (need a btf-import checkout: see conftest.PLUGIN_ROOTS).

The BTF blobs are bundled below as zlib-compressed, base64-encoded constants.  They are synthetic (no
compiler output, no third-party code), built with the btf-import test writer ``tests/btfgen.py`` of
the plugin repository (``BtfBuilder``, ``kernel_corpus`` and ``split_corpus``), so nothing is read from
disk:

* ``BTF_STANDALONE``: a small standalone BTF blob with two structs (one with bitfields), a union, an enum,
  a typedef, two functions and two variables in a ``.data`` section; its ``long int`` fixes the pointer
  size at 8.
* ``BTF_WARN``: a blob with an implausible 3-byte float, so planning emits one warning.
* ``BTF_SPLIT_MODULE`` and ``BTF_KERNEL_BASE``: a kernel module's split BTF and the kernel BTF it extends;
  the module needs the kernel as its base.
"""

from __future__ import annotations

import base64
import json
import os
import time
import zlib
from types import SimpleNamespace

import pytest
from conftest import PLUGIN_ROOTS, REQUIRE_PLUGINS

from bn_orchestrator import plugins
from bn_orchestrator.adapters import btf_import as adapter
from bn_orchestrator.adapters.base import RAW_BYTES, StrictValidator, ToolSpec
from bn_orchestrator.config import Config
from bn_orchestrator.manifest import validate_fragment
from bn_orchestrator.registry import Registry

PARSE = "btf-import.parse_btf"

BTF_STANDALONE = zlib.decompress(base64.b64decode("""
eNpdUE1Lw0AQfWmbEjDW6knwkl9QxJOIBylGL0WwICIeyjaJSXDdDWkqiteeevHk2R/on3C2M60fC7PvY9/MbvL55WEfvBYe1wdxjy2vQ1tE
6P/V2BMd0HZGeCDa9ZHXjv6dHxG2gI7Tg5/5OBTu8qec8V3m+FfmhEruxzVVG+i6dwzFu5DsiPtxz7hwmVvxXNudcOr3FXtBF5vVWnPKbLt5
OdUWVSnzHxnDUHKe5Nbf07Ad9mh7Y97z5GwpOhD9zvfs9An7Ms+9d5f/34qjNA3mZlbmJksjJ7Q1+YokhapZbawXvKKyjpXQmE+elcY4Psfl
OI6vMBzdxEistjUUpnjQKp+RtnWKCgapnTRFaXIUma6yGrm2U6UniZ2bhuSTTTMMUtUofANHwT29
"""))
BTF_STANDALONE_SHA256 = "7f68ead5c320bee3fbe797631c97d234c236a53a8d576c2882394619ef86d759"  # 561 bytes

BTF_WARN = zlib.decompress(base64.b64decode("""
eNqb/5qRQYIBAjSgWBiIGSFCjBxAwgFIc0H4AswgAsLmYAKROfl56QqZeSUM5amZRSkM5WkMAPRkCJw=
"""))
BTF_WARN_SHA256 = "953ae00725d38b1b2f671795ac4541ff19d61f3c755bc5675aa575d9f3077e08"  # 83 bytes

BTF_SPLIT_MODULE = zlib.decompress(base64.b64decode("""
eNqb/5qRQYIBAnqg2AiIy5gYGICIBSTXysjAIAJVUwAUZAXSDQxwwOQLZQCV8bJC9foB6SomsBiPP5DdzARWwscKUcfQC5Hj5wCyA4GYBYpn
QsTZQOxJEDZDWXJBaTFDdlkuCMdn5mWWgBkpqUml6Qx6ScXFDGG+EfH+fgxluRXxufkpqQwAhbkbSQ==
"""))
BTF_SPLIT_MODULE_SHA256 = "d1c96a0eab09839bf312deab7de1861ad8db095a7f82accacfd0922bb462789a"  # 214 bytes

BTF_KERNEL_BASE = zlib.decompress(base64.b64decode("""
eNp1VU1sG0UUfuN4UzcxTVpSkBCqIqC0FGS1NOkPXJo0P/QncURzKGqr1dg7drZZ7253d6IkJ4QAISGBUCVACKkXbj0Ah544FFRV3DhUiAPH
CnEp4gInhCjv7Tx7x6468pv3vTcz72/erG88EDAJZhwcNhSXAD6vAFxGnTBLgjiqhob7ZZhgGY/AOPJ9/TIcYbmME/oR0/0yzLJMtk4hP9cv
w5WB9fWB9Xf64yl/YOQK+f+QMfn6mDHFf53xCE6fMR7F6UvGVZy+YlyB3ihRrrcIoB/K7SbSk7z4DWOK6Uck9Pkunb2NxDUb+oHxEIBzh/Hz
KN5FTj4PItn1KQ/Iw+j5F/ZP8j2kp9j/z0hP85nfzR6H/N9HcnjPb0g7wUoIt1fYjmPZcfhu/rRypfEM8z+QRjhXMD2Sx/O3Zedfrt+zOB0S
ec7DtMfhhtotTG/tEybm10Xu633CRxE/xHGc97xp1q5TrHOicHoW6b+HZrAq93FZmN67avbusFN+rsAjwtK/UJh9gnK4JvK76a2/WOCdlsEh
PpPnPT6gd6x6aONsj+3z5QKP7sfphjA9/AbibWH6gcbbiF/ier8nzJv7nvqbYzyF/COkA7z3E6RXaA/yTwXHgAX8AvEhulvEN82dlHdwj1bZ
F/XoLn7bd7ifKI5vRXHPX4siL9bndb8lCh2ZOMzvpXvuO+tctwY1q+7ddzTFseOvOl30an4vP6Fyv2XgHu87bu3r5uRwPmNIv5qYqifpHTCe
tjDpHzwG/8U+yN4/ln60lONdE9wDe1l2WKY6l8i96H3n8nrO8F1Sv9T4zBifOWnZIDg7YHO5lN/bGL3PObZBdzVv2V+gd8V41Zwfpz2XDN79
Gpj3xfWaqLDtcX73fB97iZ9F8kwe+aeGztI3empPgfNvZHNNJqDD1G+HypvMpXQtSrJJP8wY9VZJRdSnCKKwXYBHl/rXH93kzkZRAPoE6CPH
QB99FfSxKWjkOlw+4WIU/rZCFqrNDOJEbUDgp5m7pqQHEhrQBA9i2VZuK5DtFDZhCwLVls0tt+FnKfiAltwNGcA2RDpTCTQjHRKXWdTxm2h5
5czc6lsr8y7yHl5dtISlmYsQ+56bbcUKlucXYaV+AUwOroLZM4vuTD7TUsNvcySrMxfOuafrS0vu+flliGJ5TSuQSRt0it7TTGYKY+l0IJPp
egoIWiHohm6RL2gFajNfcdMs0U1MfT2DDWhFESzU6+gwCoMtSJtrytMB1kf6AbQ6WM84wbqtgxe55MLH8ujYRcup7CjiDekR663X/DSRtcOQ
6BAD1CqFZqzdUHcaGGXNk5ms1WKVoBKu+q2Wr1IXb+h0fXkBM75INU19T2GFeTda1o1AQRj5YeCHCgyrZXR/3V6H7rerylSBx48Kn6lC33mS
y90/3CrA/0eLL+Q=
"""))
BTF_KERNEL_BASE_SHA256 = "5b7a195ff1f91f30e6b220bab82fd53ed2c55100e50d6ee8df31b50041da0403"  # 2324 bytes

# ---------------------------------------------------------------------------
# fixtures and helpers
# ---------------------------------------------------------------------------


@pytest.fixture
def btf_registry(tmp_path):
    """A registry of exactly the btf-import tools over the real plugin checkout (skips without one, fails on CI)."""

    def build(**overrides) -> Registry:
        manager = plugins.PluginManager(PLUGIN_ROOTS)
        if manager.package_dir("btf-import") is None:
            message = "plugin checkout not found: btf-import (set BN_EXTENSIONS_PATH)"
            if REQUIRE_PLUGINS:
                pytest.fail(message)
            pytest.skip(message)
        settings = dict(extension_paths=PLUGIN_ROOTS, allowed_roots=(str(tmp_path),), include_timing=False)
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
def standalone(tmp_path) -> str:
    return write(tmp_path, "types.btf", BTF_STANDALONE)


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def code(result) -> str:
    assert result["ok"] is False and result["data"] is None
    return result["error"]["code"]


def stand_in(monkeypatch, **overrides):
    """Replace one core callable (locate.from_bytes/needs_base/load or plan.build_plan); the rest stay real."""
    real_import = plugins.import_core
    locate = real_import("btf-import", "btf_import", "locate")
    plan = real_import("btf-import", "btf_import", "plan")
    errors = real_import("btf-import", "btf_import", "errors")

    def fake(plugin_id, pkg, module=""):
        if module == "locate":
            return SimpleNamespace(from_bytes=overrides.get("from_bytes", locate.from_bytes),
                                   needs_base=overrides.get("needs_base", locate.needs_base),
                                   load=overrides.get("load", locate.load))
        if module == "plan":
            return SimpleNamespace(build_plan=overrides.get("build_plan", plan.build_plan), describe=plan.describe,
                                   StructDef=plan.StructDef, EnumDef=plan.EnumDef, TypedefDef=plan.TypedefDef)
        return real_import(plugin_id, pkg, module)

    monkeypatch.setattr(plugins, "import_core", fake)
    return errors


def core_errors():
    return plugins.import_core("btf-import", "btf_import", "errors")


def until_cancelled(errors):
    """A core stand-in that spins until the call is cancelled, then raises (should_cancel may be positional)."""
    def impl(*args, **kwargs):
        stop = kwargs.get("should_cancel") or next((a for a in args if callable(a)), None)
        while not (stop is not None and stop()):
            time.sleep(0.005)
        raise errors.AnalysisCancelled("cancelled")
    return impl


def raising(errors, kind, message):
    def impl(*args, **kwargs):
        raise getattr(errors, kind)(message)
    return impl


# ---------------------------------------------------------------------------
# the spec and the manifest
# ---------------------------------------------------------------------------


def test_tool_specs_are_valid_and_documented():
    assert [spec.name for spec in adapter.TOOLS] == [PARSE]
    for spec in adapter.TOOLS:
        assert isinstance(spec, ToolSpec) and spec.plugin == "btf-import" and len(spec.name) <= 40
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) >= set(spec.data_schema.get("properties", {}))
        assert spec.input_schema["additionalProperties"] is False and "path" in spec.input_schema["required"]
        for argument in spec.input_schema["properties"].values():
            assert argument["description"].strip()
        assert spec.requirement == RAW_BYTES and spec.bn_sources == ()
    assert adapter.PLUGIN_ID == "btf-import" and adapter.PACKAGE == plugins.KNOWN_PLUGINS["btf-import"]


def test_manifest_fragment_lists_exactly_the_tools():
    path = os.path.join(os.path.dirname(adapter.__file__), "..", "manifest", "btf-import.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    fragment = validate_fragment(json.loads(raw.decode("utf-8")), "btf-import.json")
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in adapter.TOOLS}
    assert fragment["source"] == {"repo": "y637F9QQ2x/btf-import", "ref": "1.0.2"}


def test_missing_plugin_still_lists_the_tool(tmp_path):
    plugins.configure(())
    registry = Registry(adapter.TOOLS, Config(allowed_roots=(str(tmp_path),), include_timing=False))
    assert registry.get(PARSE) is not None
    result = registry.dispatch(PARSE, {"path": write(tmp_path, "x.btf", BTF_STANDALONE)})
    assert code(result) == "plugin_unavailable"


# ---------------------------------------------------------------------------
# conformance on the bundled fixtures (the returned data validates against the data_schema)
# ---------------------------------------------------------------------------


def test_parse_a_standalone_blob(btf_registry, standalone):
    result = btf_registry().dispatch(PARSE, {"path": standalone})
    data = ok(result)
    assert data["origin"] == "raw BTF data" and data["split"] is False
    assert data["header"] == {"big_endian": False, "hdr_len": 24, "type_len": 388, "str_len": 149,
                              "layout_len": 0, "types": 18, "first_id": 1, "last_id": 18, "base_types": None}
    assert data["ptr_size"] == 8 and data["ptr_size_source"] == "BTF long int"
    assert data["type_counts"] == [{"class": "struct", "count": 2}, {"class": "union", "count": 1},
                                   {"class": "enum", "count": 1}, {"class": "typedef", "count": 1}]
    assert [(t["name"], t["class"]) for t in data["types"]["items"]] == [
        ("point", "struct"), ("u_val", "union"), ("flags", "struct"), ("color", "enum"), ("coord", "typedef")]
    assert data["types"]["total"] == 5
    assert data["prototypes"] == [{"name": "do_thing", "linkage": "global", "varargs": False},
                                  {"name": "helper", "linkage": "static", "varargs": False}]
    assert data["prototypes_total"] == 2 and data["externs"] == [] and data["externs_total"] == 0
    assert data["variables"] == [
        {"name": "global_counter", "section": ".data", "offset": 0, "size": 4, "type": "int32_t",
         "linkage": "global"},
        {"name": "mode", "section": ".data", "offset": 8, "size": 4, "type": "enum color", "linkage": "global"}]
    assert data["variables_total"] == 2
    kinds = {row["kind"]: row["count"] for row in data["kinds"]}
    assert kinds == {"INT": 5, "PTR": 1, "STRUCT": 2, "UNION": 1, "ENUM": 1, "TYPEDEF": 1, "FUNC": 2,
                     "FUNC_PROTO": 2, "VAR": 2, "DATASEC": 1}
    assert all(row["use"] for row in data["kinds"]) and data["unknown_kinds"] == []
    assert data["stats"] == {"bitfields": 2, "locsec_sites": 0, "decl_tags": 0, "type_tags": []}
    assert data["renamed"] == [] and data["skipped"] == [] and data["ambiguous"] == [] and data["named_only"] == []
    assert data["warnings"] == [] and result["warnings"] == []
    assert result["meta"]["inputs"][0]["sha256"] == BTF_STANDALONE_SHA256
    assert result["meta"]["bytes_read"] == len(BTF_STANDALONE) and result["meta"]["truncated"] is False


def test_pages_the_type_definitions(btf_registry, standalone):
    result = btf_registry().dispatch(PARSE, {"path": standalone, "limit": 2})
    page = result["data"]["types"]
    assert page["returned"] == 2 and page["total"] == 5 and page["next_offset"] == 2
    assert result["meta"]["truncated"] is True
    second = ok(btf_registry().dispatch(PARSE, {"path": standalone, "offset": 4}))["types"]
    assert [t["name"] for t in second["items"]] == ["coord"] and second["next_offset"] is None


def test_parse_a_split_module_with_its_kernel_base(btf_registry, tmp_path):
    registry = btf_registry()
    arguments = {"path": write(tmp_path, "module.btf", BTF_SPLIT_MODULE),
                 "base_path": write(tmp_path, "vmlinux.btf", BTF_KERNEL_BASE), "split_only": True}
    result = registry.dispatch(PARSE, arguments)
    data = ok(result)
    assert data["split"] is True and data["header"]["base_types"] == 76
    assert data["header"]["first_id"] == 77 and data["header"]["types"] == 7
    names = {t["name"] for t in data["types"]["items"]}
    assert {"kvm", "vmx_mode"} <= names
    assert data["prototypes"] == [{"name": "kvm_init", "linkage": "global", "varargs": False}]
    assert [(v["name"], v["section"]) for v in data["variables"]] == [("kvm_debug", ".bss")]
    assert result["meta"]["bytes_read"] == len(BTF_SPLIT_MODULE) + len(BTF_KERNEL_BASE)
    assert {item["name"] for item in result["meta"]["inputs"]} == {"module.btf", "vmlinux.btf"}


def test_split_blob_without_a_base_is_rejected(btf_registry, tmp_path):
    result = btf_registry().dispatch(PARSE, {"path": write(tmp_path, "module.btf", BTF_SPLIT_MODULE)})
    assert code(result) == "invalid_input" and "split BTF" in result["error"]["message"]


def test_base_path_is_ignored_for_a_standalone_blob(btf_registry, tmp_path):
    arguments = {"path": write(tmp_path, "types.btf", BTF_STANDALONE),
                 "base_path": write(tmp_path, "vmlinux.btf", BTF_KERNEL_BASE)}
    result = btf_registry().dispatch(PARSE, arguments)
    assert ok(result)["split"] is False
    assert any("base_path was ignored" in warning for warning in result["warnings"])


def test_planning_warnings_are_reported(btf_registry, tmp_path):
    result = btf_registry().dispatch(PARSE, {"path": write(tmp_path, "warn.btf", BTF_WARN)})
    data = ok(result)
    assert any("raw bytes are used" in warning for warning in data["warnings"])


def test_warnings_beyond_the_cap_are_summarized(btf_registry, tmp_path, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_WARNINGS", 0)
    result = btf_registry().dispatch(PARSE, {"path": write(tmp_path, "warn.btf", BTF_WARN)})
    data = ok(result)
    assert data["warnings"] == []
    assert any("more BTF warnings are not listed" in warning for warning in result["warnings"])


def test_long_lists_are_capped_with_a_total(btf_registry, standalone, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_LIST", 1)
    result = btf_registry().dispatch(PARSE, {"path": standalone})
    data = ok(result)
    assert len(data["prototypes"]) == 1 and data["prototypes_total"] == 2
    assert result["meta"]["truncated"] is True
    assert any("prototypes are listed" in warning for warning in result["warnings"])


# ---------------------------------------------------------------------------
# empty, malformed and other inputs
# ---------------------------------------------------------------------------


def test_empty_file_is_unsupported(btf_registry, tmp_path):
    result = btf_registry().dispatch(PARSE, {"path": write(tmp_path, "empty.bin", b"")})
    assert code(result) == "unsupported_binary" and "is empty" in result["error"]["message"]


def test_a_file_without_btf_is_unsupported(btf_registry, tmp_path):
    result = btf_registry().dispatch(PARSE, {"path": write(tmp_path, "junk.bin", b"not a BTF blob at all" * 8)})
    assert code(result) == "unsupported_binary" and "has no BTF to read" in result["error"]["message"]


def test_a_truncated_blob_is_analysis_failed(btf_registry, tmp_path):
    result = btf_registry().dispatch(PARSE, {"path": write(tmp_path, "cut.btf", BTF_STANDALONE[:-3])})
    assert code(result) == "analysis_failed" and "malformed" in result["error"]["message"]


def test_bad_arguments_are_rejected_by_the_schema(btf_registry, standalone):
    registry = btf_registry()
    assert code(registry.dispatch(PARSE, {"path": standalone, "ptr_size_hint": 3})) == "invalid_input"
    assert code(registry.dispatch(PARSE, {"path": standalone, "arch_hint": "x86 64"})) == "invalid_input"
    assert code(registry.dispatch(PARSE, {"path": standalone, "limit": 0})) == "invalid_input"


# ---------------------------------------------------------------------------
# defensive branches (stand-in core)
# ---------------------------------------------------------------------------


def test_cancellation_while_reading_becomes_a_timeout(btf_registry, standalone, monkeypatch):
    registry = btf_registry()
    errors = core_errors()
    stand_in(monkeypatch, from_bytes=until_cancelled(errors))
    result = registry.dispatch(PARSE, {"path": standalone}, deadline=time.monotonic() + 0.3)
    assert code(result) == "timeout"


def test_a_core_limit_becomes_limit_exceeded(btf_registry, standalone, monkeypatch):
    registry = btf_registry()
    errors = core_errors()
    stand_in(monkeypatch, from_bytes=raising(errors, "LimitError", "BTF data larger than the limit"))
    assert code(registry.dispatch(PARSE, {"path": standalone})) == "limit_exceeded"


def test_a_core_limit_while_loading_becomes_limit_exceeded(btf_registry, standalone, monkeypatch):
    registry = btf_registry()
    errors = core_errors()
    stand_in(monkeypatch, load=raising(errors, "LimitError", "too much decompressed BTF"))
    assert code(registry.dispatch(PARSE, {"path": standalone})) == "limit_exceeded"


def test_cancellation_while_loading_becomes_a_timeout(btf_registry, standalone, monkeypatch):
    registry = btf_registry()
    errors = core_errors()
    stand_in(monkeypatch, load=until_cancelled(errors))
    result = registry.dispatch(PARSE, {"path": standalone}, deadline=time.monotonic() + 0.3)
    assert code(result) == "timeout"


def test_cancellation_while_planning_becomes_a_timeout(btf_registry, standalone, monkeypatch):
    registry = btf_registry()
    errors = core_errors()
    stand_in(monkeypatch, build_plan=until_cancelled(errors))
    result = registry.dispatch(PARSE, {"path": standalone}, deadline=time.monotonic() + 0.3)
    assert code(result) == "timeout"


def test_a_base_that_does_not_fit_is_an_input_error(btf_registry, tmp_path, monkeypatch):
    registry = btf_registry()
    errors = core_errors()
    stand_in(monkeypatch, load=raising(errors, "ParseError", "base does not match: type id 99 past the last 10"))
    arguments = {"path": write(tmp_path, "types.btf", BTF_STANDALONE),
                 "base_path": write(tmp_path, "vmlinux.btf", BTF_KERNEL_BASE)}
    result = registry.dispatch(PARSE, arguments)
    assert code(result) == "invalid_input" and "does not fit" in result["error"]["message"]
