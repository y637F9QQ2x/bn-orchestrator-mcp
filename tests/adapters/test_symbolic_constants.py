"""symbolic-constants adapter tests (need a symbolic-constants checkout: see conftest.PLUGIN_ROOTS).

The three tools run against the plugin's pinned 1.0.0 public core:

* ``lookup_value`` and ``parse_number`` are ``none`` tools; ``lookup_value`` reads the plugin's bundled
  offline corpus (``data/constants.json.gz``, win32metadata + musl) through the imported core module's own
  loader, so it needs the checkout but no fixture of ours.
* ``parse_header_defines`` is ``raw_bytes``; the synthetic C header below is bundled as a zlib-compressed,
  base64-encoded constant (the way the go-recover adapter test bundles its Go program). It is plain ASCII
  and holds only plain object-like integer ``#define NAME value`` directives that both core versions import
  and count identically: no redefinitions, function-like macros or reserved names (which the pinned 1.0.0
  core and the local checkout count differently), and no character constants or model-dependent casts.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import time
import zlib
from types import ModuleType, SimpleNamespace

import pytest
from conftest import PLUGIN_ROOTS, REQUIRE_PLUGINS

from bn_orchestrator import plugins
from bn_orchestrator.adapters import symbolic_constants as adapter
from bn_orchestrator.adapters.base import NONE, RAW_BYTES, StrictValidator, ToolSpec
from bn_orchestrator.config import Config
from bn_orchestrator.manifest import validate_fragment
from bn_orchestrator.registry import Registry

LOOKUP = "symbolic-constants.lookup_value"
NUMBER = "symbolic-constants.parse_number"
DEFINES = "symbolic-constants.parse_header_defines"
TOOL_NAMES = [LOOKUP, NUMBER, DEFINES]

HEADER_SHA256 = "d293a5cb4d4f879914133220ecb3f04727b4e45a7dd7ca0e8606da7d758ae66d"
HEADER = zlib.decompress(base64.b64decode(
    "eNrT11IorswryUgtyUxWyEhNTEktUkjLL1IAigAlcpPyczKTdZPz84pLEvNKihUSUxILSoBKSlKLSxS09LmUU1LTMvNS"
    "Fdz8/eMdFQxR+E4KRih8ZwUNiLIaiLQmXNbJMSg+QsGgwtAARShSQQMiow2WQ6j3cw2Jd/NxdAcKWxhAAIqcr2OwN1DO"
    "PA0CuADn+0Wk"
))

#: A second, deliberately messy header (plain ASCII, written here, not from any SDK) that exercises the skip
#: reasons, conflicts and unresolved examples the first HEADER has none of.  It holds a function-like macro
#: (skipped quietly), a reserved name (skipped quietly), a name redefined with another value (a conflict) and a
#: definition that references an undefined identifier (an unresolved example).  The pinned 1.0.0 core and the
#: local checkout import the same constants, group them into the same families and agree on the skip reasons,
#: conflicts and the unresolved example; only the total #define directive count diverges, so the tests below do
#: not assert it (this was verified against a fresh 1.0.0 clone).
MIXED_HEADER = (
    b"#define WIDGET_WIDTH 10\n"
    b"#define WIDGET_HEIGHT 20\n"
    b"#define GADGET_MODE 3\n"
    b"#define SQUARE(x) ((x) * (x))\n"
    b"#define _RESERVED_NAME 1\n"
    b"#define WIDGET_WIDTH 99\n"
    b"#define NEEDS_UNKNOWN (SOME_UNDEFINED + 1)\n"
)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def code(result) -> str:
    assert result["ok"] is False and result["data"] is None
    return result["error"]["code"]


def names(data) -> list:
    return [item["name"] for item in data["candidates"]["items"]]


def write(tmp_path, name: str, content: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(content)
    return str(path)


def patch_core(monkeypatch, **replacements):
    """Replace the named symbolic-constants core modules; the others stay real.

    The same stand-in technique ``tests/adapters/test_go_recover.py`` uses for ``recover``: it reaches the
    adapter's defensive branches (an unlocatable or unreadable corpus, a core that cancels or hits a limit)
    without a corrupt data file on disk.  Pass a core module name to the object the adapter should import for it.
    """
    real_import = plugins.import_core

    def fake(plugin_id, pkg, module=""):
        if module in replacements:
            return replacements[module]
        return real_import(plugin_id, pkg, module)

    monkeypatch.setattr(plugins, "import_core", fake)


def fake_core_module(name: str = "corpus", **attributes) -> ModuleType:
    """A hashable stand-in core module (SimpleNamespace is unhashable, and the corpus cache keys on the module)."""
    module = ModuleType(name)
    for key, value in attributes.items():
        setattr(module, key, value)
    return module


# ---------------------------------------------------------------------------
# the specs and the manifest
# ---------------------------------------------------------------------------


def test_tool_specs_are_valid_and_documented():
    assert [spec.name for spec in adapter.TOOLS] == TOOL_NAMES
    for spec in adapter.TOOLS:
        assert isinstance(spec, ToolSpec) and spec.plugin == "symbolic-constants" and len(spec.name) <= 63
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) >= set(spec.data_schema.get("properties", {}))
        assert spec.input_schema["additionalProperties"] is False
        for argument in spec.input_schema["properties"].values():
            assert argument["description"].strip()
        assert spec.bn_sources == ()
    assert {spec.name: spec.requirement for spec in adapter.TOOLS} == {LOOKUP: NONE, NUMBER: NONE, DEFINES: RAW_BYTES}
    assert DEFINES == TOOL_NAMES[2]
    assert "path" in adapter.TOOLS[2].input_schema["required"]
    assert adapter.PLUGIN_ID == "symbolic-constants"
    assert adapter.PACKAGE == plugins.KNOWN_PLUGINS["symbolic-constants"]


def test_manifest_fragment_lists_exactly_the_tools():
    path = os.path.join(os.path.dirname(adapter.__file__), "..", "manifest", "symbolic-constants.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    fragment = validate_fragment(json.loads(raw.decode("utf-8")), "symbolic-constants.json")
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in adapter.TOOLS}
    assert fragment["source"] == {"repo": "y637F9QQ2x/symbolic-constants", "ref": "1.0.1"}


def test_missing_plugin_still_lists_the_tools(tmp_path):
    plugins.configure(())
    registry = Registry(adapter.TOOLS, Config(allowed_roots=(str(tmp_path),), include_timing=False))
    header = write(tmp_path, "defs.h", HEADER)
    arguments = {LOOKUP: {"value": 1}, NUMBER: {"text": "1"}, DEFINES: {"path": header}}
    for name in TOOL_NAMES:
        assert registry.get(name) is not None
        assert code(registry.dispatch(name, arguments[name])) == "plugin_unavailable", name


# ---------------------------------------------------------------------------
# lookup_value
# ---------------------------------------------------------------------------


def test_lookup_value_names_a_windows_constant(plugin_registry):
    data = ok(plugin_registry("symbolic-constants").dispatch(LOOKUP, {"value": "0x80000002", "width": 4,
                                                                       "os": "windows"}))
    assert data["value"] == "0x80000002" and data["width"] == 4 and data["os"] == "windows" and data["arch"] is None
    assert "HKEY_LOCAL_MACHINE" in names(data)
    hkey = next(item for item in data["candidates"]["items"] if item["name"] == "HKEY_LOCAL_MACHINE")
    assert hkey["value"] == "0x80000002" and hkey["parts"] == [] and hkey["tier"] == 4
    assert hkey["family"] == {"id": "bundled:windows:HKEY", "name": "HKEY",
                              "title": "Predefined registry keys (HKEY_*)", "os": "windows", "flags": False,
                              "source": "bundled"}


def test_lookup_value_matches_a_sign_extended_64_bit_operand(plugin_registry):
    data = ok(plugin_registry("symbolic-constants").dispatch(LOOKUP, {"value": "0xffffffffc0000022", "width": 8,
                                                                      "os": "windows"}))
    assert "STATUS_ACCESS_DENIED" in names(data)


def test_lookup_value_pages_a_common_value(plugin_registry):
    result = plugin_registry("symbolic-constants").dispatch(LOOKUP, {"value": 1, "os": "windows", "limit": 5})
    page = ok(result)["candidates"]
    assert page["returned"] == 5 and page["total"] > 50 and page["next_offset"] == 5
    assert result["meta"]["truncated"] is True


def test_lookup_value_filters_by_name(plugin_registry):
    data = ok(plugin_registry("symbolic-constants").dispatch(LOOKUP, {"value": 1, "os": "windows",
                                                                      "name_contains": "DLL_PROCESS_ATTACH"}))
    assert names(data) == ["DLL_PROCESS_ATTACH"]


def test_lookup_value_without_os_searches_all_and_can_be_empty(plugin_registry):
    registry = plugin_registry("symbolic-constants")
    both = ok(registry.dispatch(LOOKUP, {"value": 1}))
    assert both["os"] is None and both["candidates"]["total"] > 0
    empty = ok(registry.dispatch(LOOKUP, {"value": "0x1234567890abcdef", "width": 8}))
    assert empty["candidates"]["total"] == 0 and empty["candidates"]["items"] == []


def test_lookup_value_rejects_bad_arguments(plugin_registry):
    registry = plugin_registry("symbolic-constants")
    assert code(registry.dispatch(LOOKUP, {"value": "0xZZ"})) == "invalid_input"
    assert code(registry.dispatch(LOOKUP, {"value": 1, "width": 3})) == "invalid_input"
    assert code(registry.dispatch(LOOKUP, {"value": 1, "os": "mac"})) == "invalid_input"


def test_lookup_value_marks_the_scan_cap(plugin_registry, monkeypatch):
    # with the per-lookup scan cap set to one, a common value overflows it: the result is marked truncated and
    # says how to narrow the search.  1 (windows) ranks well over fifty names, so exactly one is kept.
    monkeypatch.setattr(adapter, "MAX_SCAN", 1)
    result = plugin_registry("symbolic-constants").dispatch(LOOKUP, {"value": 1, "os": "windows"})
    data = ok(result)
    assert data["candidates"]["total"] == 1
    assert result["meta"]["truncated"] is True
    assert any("more than 1 names matched" in warning for warning in result["warnings"])


def test_parse_value_rejects_a_boolean_and_an_out_of_range_int(plugin_registry):
    # the value normalizer guards the two inputs the argument schema cannot: a JSON boolean (a bool is an int in
    # Python) and an integer beyond the 64-bit range (a string value could carry one).
    plugin_registry("symbolic-constants")  # point the plugin manager at the checkout so import_core works
    values = plugins.import_core("symbolic-constants", "symbolic_constants", "values")
    with pytest.raises(adapter.InputError, match="not a boolean"):
        adapter._parse_value(values, True)
    with pytest.raises(adapter.InputError, match="does not fit in 64 bits"):
        adapter._parse_value(values, 1 << 64)


def test_lookup_value_without_a_locatable_corpus_is_unavailable(plugin_registry, monkeypatch):
    # a core module with no __file__/__loader__ cannot say where the bundled corpus is: an honest plugin_unavailable
    registry = plugin_registry("symbolic-constants")
    patch_core(monkeypatch, corpus=fake_core_module())
    result = registry.dispatch(LOOKUP, {"value": 1})
    assert code(result) == "plugin_unavailable"
    assert "cannot be located in the checkout" in result["error"]["message"]


def test_lookup_value_when_the_corpus_cannot_be_read_is_unavailable(plugin_registry, monkeypatch):
    # the loader is found but its get_data fails (a removed or unreadable data file): plugin_unavailable, not a crash
    registry = plugin_registry("symbolic-constants")

    def boom(_path):
        raise OSError("device not ready")

    module = fake_core_module(__file__="pkg/symbolic_constants/core/corpus.py",
                              __loader__=SimpleNamespace(get_data=boom))
    patch_core(monkeypatch, corpus=module)
    result = registry.dispatch(LOOKUP, {"value": 1})
    assert code(result) == "plugin_unavailable"
    assert "could not be read" in result["error"]["message"]


def test_lookup_value_when_the_corpus_is_corrupt_is_unavailable(plugin_registry, monkeypatch):
    # the data file is read but load_bundled rejects it (a ParseError/LimitError is a ValueError): plugin_unavailable
    registry = plugin_registry("symbolic-constants")

    def load_bundled(_raw):
        raise ValueError("damaged gzip data")

    module = fake_core_module(__file__="pkg/symbolic_constants/core/corpus.py",
                              __loader__=SimpleNamespace(get_data=lambda _path: b"not a real corpus"),
                              load_bundled=load_bundled)
    patch_core(monkeypatch, corpus=module)
    result = registry.dispatch(LOOKUP, {"value": 1})
    assert code(result) == "plugin_unavailable"
    assert "is invalid" in result["error"]["message"]


def test_lookup_value_reuses_a_corpus_cached_during_the_lock(plugin_registry, monkeypatch):
    # the double-checked-locking path: another call filled the cache while this one waited for the lock, so the
    # cached corpus is returned without reloading.  Here that corpus is empty, so the lookup finds no names.
    registry = plugin_registry("symbolic-constants")
    corpus_module = plugins.import_core("symbolic-constants", "symbolic_constants", "corpus")
    sentinel = corpus_module.empty()

    class CacheFilledUnderLock(dict):
        """Empty on the check before the lock, filled on the check inside it."""

        def __init__(self):
            super().__init__()
            self._seen = 0

        def get(self, key, default=None):
            self._seen += 1
            return sentinel if self._seen >= 2 else None

    monkeypatch.setattr(adapter, "_CORPUS_CACHE", CacheFilledUnderLock())
    data = ok(registry.dispatch(LOOKUP, {"value": 1, "os": "windows"}))
    assert data["candidates"]["total"] == 0 and data["candidates"]["items"] == []


# ---------------------------------------------------------------------------
# parse_number
# ---------------------------------------------------------------------------


def test_parse_number_shows_signed_and_unsigned_views(plugin_registry):
    data = ok(plugin_registry("symbolic-constants").dispatch(NUMBER, {"text": "0x80000002", "width": 4}))
    assert data["text"] == "0x80000002" and data["value"] == "2147483650" and data["hex"] == "0x80000002"
    assert data["requested_width"] == 4
    assert data["widths"]["4"] == {"signed": "-2147483646", "unsigned": "0x80000002", "fits": True}
    assert data["widths"]["1"]["fits"] is False


def test_parse_number_handles_a_64_bit_unsigned_view(plugin_registry):
    data = ok(plugin_registry("symbolic-constants").dispatch(NUMBER, {"text": "-1"}))
    assert data["value"] == "-1" and data["hex"] == "-0x1" and data["requested_width"] is None
    assert data["widths"]["8"] == {"signed": "-1", "unsigned": "0xffffffffffffffff", "fits": True}
    assert data["widths"]["1"] == {"signed": "-1", "unsigned": "0xff", "fits": True}


def test_parse_number_rejects_a_non_number(plugin_registry):
    result = plugin_registry("symbolic-constants").dispatch(NUMBER, {"text": "nope"})
    assert code(result) == "invalid_input" and "not a number" in result["error"]["message"]


# ---------------------------------------------------------------------------
# parse_header_defines
# ---------------------------------------------------------------------------


def test_parse_header_defines_extracts_constants(plugin_registry, tmp_path):
    assert hashlib.sha256(HEADER).hexdigest() == HEADER_SHA256
    path = write(tmp_path, "defs.h", HEADER)
    result = plugin_registry("symbolic-constants").dispatch(DEFINES, {"path": path})
    data = ok(result)
    assert data["file"] == {"name": "defs.h", "size": len(HEADER)} and data["data_model"] == "LP64"
    assert data["empty"] is False and data["directives"] == 7 and data["lines"] == 8
    assert data["conflicts"] == 0 and data["conflict_examples"] == []
    assert data["skipped"] == {}
    assert data["families"] == {"BAR": 2, "FOO": 3, "NET": 2}
    assert data["unresolved_examples"] == []
    constants = {item["name"]: item for item in data["constants"]["items"]}
    assert data["constants"]["total"] == 7 and set(constants) >= {"FOO_C", "BAR_Y", "NET_FLAG"}
    assert constants["FOO_C"] == {"name": "FOO_C", "value": "3", "hex": "0x3"}
    assert constants["NET_FLAG"] == {"name": "NET_FLAG", "value": "2147483648", "hex": "0x80000000"}


def test_parse_header_defines_pages_the_constants(plugin_registry, tmp_path):
    path = write(tmp_path, "defs.h", HEADER)
    result = plugin_registry("symbolic-constants").dispatch(DEFINES, {"path": path, "limit": 3})
    page = ok(result)["constants"]
    assert page["returned"] == 3 and page["total"] == 7 and page["next_offset"] == 3
    assert result["meta"]["truncated"] is True


def test_parse_header_defines_honours_data_model_and_prefixes(plugin_registry, tmp_path):
    path = write(tmp_path, "defs.h", HEADER)
    data = ok(plugin_registry("symbolic-constants").dispatch(DEFINES, {"path": path, "data_model": "LLP64",
                                                                       "prefixes": ["FOO_"]}))
    assert data["data_model"] == "LLP64"
    assert {item["name"] for item in data["constants"]["items"]} == {"FOO_A", "FOO_B", "FOO_C"}
    assert data["families"] == {"FOO": 3}


def test_parse_header_defines_rejects_a_bad_data_model(plugin_registry, tmp_path):
    path = write(tmp_path, "defs.h", HEADER)
    result = plugin_registry("symbolic-constants").dispatch(DEFINES, {"path": path, "data_model": "ZORP"})
    assert code(result) == "invalid_input"


def test_parse_header_defines_reports_skips_conflicts_and_unresolved(plugin_registry, tmp_path):
    path = write(tmp_path, "mixed.h", MIXED_HEADER)
    data = ok(plugin_registry("symbolic-constants").dispatch(DEFINES, {"path": path}))
    # the imported constants and their families (identical on the pinned 1.0.0 core and the local checkout)
    assert data["empty"] is False and data["constants"]["total"] == 3
    assert data["families"] == {"GADGET": 1, "WIDGET": 2}
    constants = {item["name"]: item["value"] for item in data["constants"]["items"]}
    assert constants == {"WIDGET_WIDTH": "10", "WIDGET_HEIGHT": "20", "GADGET_MODE": "3"}
    # the first definition wins; the later "WIDGET_WIDTH 99" is one conflict
    assert data["conflicts"] == 1 and data["conflict_examples"] == ["WIDGET_WIDTH"]
    # a function-like macro and a reserved name are skipped quietly; an unknown identifier gives an example
    assert data["skipped"] == {"function-like macro": 1, "reserved name": 1, "unknown identifier": 1}
    assert data["unresolved_examples"] == [{"name": "NEEDS_UNKNOWN", "reason": "unknown identifier"}]
    # the #define directive total diverges between the core versions, so it is not asserted here


def test_parse_header_defines_puts_everything_in_one_family(plugin_registry, tmp_path):
    # the 'family' argument overrides the group-by-prefix default: every imported constant lands in one family
    path = write(tmp_path, "mixed.h", MIXED_HEADER)
    data = ok(plugin_registry("symbolic-constants").dispatch(DEFINES, {"path": path, "family": "CONSTS"}))
    assert data["families"] == {"CONSTS": 3}
    assert {item["name"] for item in data["constants"]["items"]} == {"WIDGET_WIDTH", "WIDGET_HEIGHT", "GADGET_MODE"}


def test_parse_header_defines_rejects_an_oversized_header(plugin_registry, tmp_path, monkeypatch):
    # a header larger than the adapter's cap is refused before the core runs, with the size in the details
    monkeypatch.setattr(adapter, "MAX_HEADER_BYTES", 8)
    path = write(tmp_path, "mixed.h", MIXED_HEADER)
    result = plugin_registry("symbolic-constants").dispatch(DEFINES, {"path": path})
    assert code(result) == "limit_exceeded"
    assert "more than the 8 bytes" in result["error"]["message"]
    assert result["error"]["details"] == {"size": len(MIXED_HEADER), "max_bytes": 8}


def test_parse_header_defines_cancellation_becomes_a_timeout(plugin_registry, tmp_path, monkeypatch):
    # a core that reports it was cancelled is turned into the precise timeout error for the caller
    registry = plugin_registry("symbolic-constants")
    real_defines = plugins.import_core("symbolic-constants", "symbolic_constants", "defines")

    def parse_defines(data, data_model, should_cancel=None, **options):
        while not should_cancel():
            time.sleep(0.01)
        raise real_defines.AnalysisCancelled("cancelled while reading the header")

    patch_core(monkeypatch, defines=SimpleNamespace(
        parse_defines=parse_defines, AnalysisCancelled=real_defines.AnalysisCancelled,
        LimitError=real_defines.LimitError))
    path = write(tmp_path, "defs.h", HEADER)
    result = registry.dispatch(DEFINES, {"path": path}, deadline=time.monotonic() + 0.3)
    assert code(result) == "timeout"


def test_parse_header_defines_unexpected_cancellation_is_surfaced(plugin_registry, tmp_path, monkeypatch):
    # if the core reports cancelled while the call is neither cancelled nor past its deadline, the exception is
    # re-raised, not swallowed: it surfaces as an error rather than a silently empty result
    registry = plugin_registry("symbolic-constants")
    real_defines = plugins.import_core("symbolic-constants", "symbolic_constants", "defines")

    def parse_defines(data, data_model, should_cancel=None, **options):
        raise real_defines.AnalysisCancelled("cancelled for a reason the orchestrator did not ask for")

    patch_core(monkeypatch, defines=SimpleNamespace(
        parse_defines=parse_defines, AnalysisCancelled=real_defines.AnalysisCancelled,
        LimitError=real_defines.LimitError))
    path = write(tmp_path, "defs.h", HEADER)
    result = registry.dispatch(DEFINES, {"path": path})
    assert code(result) == "internal_error"


def test_parse_header_defines_core_limit_becomes_limit_exceeded(plugin_registry, tmp_path, monkeypatch):
    # a hard core limit the input schema cannot bound (too many families) surfaces as limit_exceeded
    registry = plugin_registry("symbolic-constants")
    real_defines = plugins.import_core("symbolic-constants", "symbolic_constants", "defines")

    def parse_defines(data, data_model, should_cancel=None, **options):
        raise real_defines.LimitError("the header's constants fall into more than 4096 families")

    patch_core(monkeypatch, defines=SimpleNamespace(
        parse_defines=parse_defines, AnalysisCancelled=real_defines.AnalysisCancelled,
        LimitError=real_defines.LimitError))
    path = write(tmp_path, "defs.h", HEADER)
    result = registry.dispatch(DEFINES, {"path": path})
    assert code(result) == "limit_exceeded"
    assert "exceeds a core limit" in result["error"]["message"]
    assert "more than 4096 families" in result["error"]["message"]
