"""func-patterns adapter tests (need a func-patterns checkout: see conftest.PLUGIN_ROOTS).

The fixtures are small and synthetic, inlined rather than committed as files:

* ``PATTERN_XML``: a four-entry Ghidra/Patfind ``<patternlist>`` written with the same shapes the plugin's
  own ``tests/patgen.py`` builds (a ``<pattern>`` with align, setcontext, a funcstart carrying every
  attribute; a ``<patternpairs>`` that expands to a possiblefuncstart; and a codeboundary). It exercises all
  three action kinds for func-patterns.parse_pattern_file.
* ``CODE``: a flat byte image whose middle holds the classic ``90 90 55 89 e5`` prologue, a fully fixed
  pattern of the bundled x86 gcc patterns, so func-patterns.scan finds a funcstart there. The surrounding
  bytes are all distinct, so nothing is skipped as padding.

func-patterns.scan and func-patterns.list_architectures use the real bundled Ghidra patterns
(``func_patterns/data/ghidra_patterns.json.gz``), which the adapter reads through the core module's loader.
"""

from __future__ import annotations

import json
import os
import time
from types import SimpleNamespace

import pytest
from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REQUIRE_PLUGINS
from fixtures.builders import build_elf_header

from bn_orchestrator import plugins
from bn_orchestrator.adapters import func_patterns as adapter
from bn_orchestrator.adapters.base import NONE, RAW_BYTES, StrictValidator, ToolSpec
from bn_orchestrator.config import Config
from bn_orchestrator.manifest import validate_fragment
from bn_orchestrator.registry import Registry

SCAN = "func-patterns.scan"
PARSE = "func-patterns.parse_pattern_file"
LIST = "func-patterns.list_architectures"
RAW_TOOLS = (SCAN, PARSE)

#: A classic prologue (nop; nop; push ebp; mov ebp,esp), a fully fixed pattern of the bundled x86 gcc patterns.
PROLOGUE = b"\x90\x90\x55\x89\xe5"
#: Distinct bytes around the prologue so none of it is skipped as a padding run (>= 32 equal bytes).
CODE = bytes(range(40)) + PROLOGUE + bytes(range(200, 256))

PATTERN_XML = (
    "<patternlist>\n"
    '<pattern mark="2"><data>0x90 0x90 0x55 0x89 0xe5</data>'
    '<align mark="0" bits="2"/>'
    '<setcontext name="TMode" value="1"/>'
    '<funcstart after="function" validcode="3" label="prologue" noreturn="true" thunk="true" section="\\.text"/>'
    "</pattern>\n"
    '<patternpairs totalbits="8" postbits="4">'
    "<prepatterns><data>0xc3</data></prepatterns>"
    '<postpatterns><data>0x55 0x8b 0xec</data><possiblefuncstart validcodemax="5"/></postpatterns>'
    "</patternpairs>\n"
    "<pattern><data>0xcc 0xcc</data><codeboundary/></pattern>\n"
    "</patternlist>\n"
)


# ---------------------------------------------------------------------------
# fixtures and helpers
# ---------------------------------------------------------------------------


@pytest.fixture
def fp_registry(tmp_path):
    """A registry whose plugin roots hold func-patterns (skips without one, fails on CI)."""

    def build(**overrides) -> Registry:
        manager = plugins.PluginManager(PLUGIN_ROOTS)
        if manager.package_dir("func-patterns") is None:
            message = "plugin checkout not found: func-patterns (set BN_EXTENSIONS_PATH)"
            if REQUIRE_PLUGINS:
                pytest.fail(message)
            pytest.skip(message)
        settings = dict(extension_paths=PLUGIN_ROOTS, allowed_roots=(FIXTURES_DIR, str(tmp_path)),
                        include_timing=False)
        settings.update(overrides)
        return Registry.discover(Config(**settings))

    return build


def write(tmp_path, name: str, data: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


@pytest.fixture
def code_file(tmp_path) -> str:
    return write(tmp_path, "firmware.bin", CODE)


@pytest.fixture
def pattern_file(tmp_path) -> str:
    return write(tmp_path, "patterns.xml", PATTERN_XML.encode("utf-8"))


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def code(result) -> str:
    assert result["ok"] is False and result["data"] is None
    return result["error"]["code"]


def stand_in(monkeypatch, **modules):
    """Replace the named func-patterns core modules with the given stand-ins; the rest stay real.

    Mirrors tests/adapters/test_go_recover.py's stand_in_recover: the adapter imports its core
    lazily through plugins.import_core, so swapping that one function reaches every _Core import.
    Core modules not named here are imported for real, so core.errors stays the genuine module
    (the adapter's ``except core.errors.*`` clauses still catch the stand-in's exceptions).
    """
    real_import = plugins.import_core

    def fake(plugin_id, pkg, module=""):
        if module in modules:
            return modules[module]
        return real_import(plugin_id, pkg, module)

    monkeypatch.setattr(plugins, "import_core", fake)
    return real_import


def _raise(exc):
    raise exc


def _unreadable(_path):
    raise OSError("the bundled data is unreadable in this test")


def _cancelled():
    """The real AnalysisCancelled, raised by a stand-in once the caller asks it to stop (as the core would)."""
    return plugins.import_core("func-patterns", "func_patterns", "errors").AnalysisCancelled("cancelled")


def _spin_parse(source, where="", should_cancel=None):
    """A stand-in parse_xml that runs until the deadline passes, then reports the stop like the real reader."""
    while should_cancel is None or not should_cancel():
        time.sleep(0.01)
    raise _cancelled()


def _spin_scan(readers, index, *, should_cancel=None, **kwargs):
    """A stand-in scan that runs until the deadline passes, then reports the stop like the real matcher."""
    while should_cancel is None or not should_cancel():
        time.sleep(0.01)
    raise _cancelled()


# ---------------------------------------------------------------------------
# the specs and the manifest
# ---------------------------------------------------------------------------


def test_tool_specs_are_valid_and_documented():
    names = [spec.name for spec in adapter.TOOLS]
    assert names == [SCAN, PARSE, LIST]
    for spec in adapter.TOOLS:
        assert isinstance(spec, ToolSpec) and spec.plugin == "func-patterns" and len(spec.name) <= 40
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) >= set(spec.data_schema.get("properties", {}))
        assert spec.input_schema["additionalProperties"] is False
        for argument in spec.input_schema["properties"].values():
            assert argument["description"].strip()
        expected = NONE if spec.name == LIST else RAW_BYTES
        assert spec.requirement == expected
        assert "path" in spec.input_schema["required"] if expected == RAW_BYTES else "path" not in \
            spec.input_schema["properties"]
        assert spec.bn_sources == ()
    assert adapter.PLUGIN_ID == "func-patterns" and adapter.PACKAGE == plugins.KNOWN_PLUGINS["func-patterns"]


def test_manifest_fragment_lists_exactly_the_tools():
    path = os.path.join(os.path.dirname(adapter.__file__), "..", "manifest", "func-patterns.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    fragment = validate_fragment(json.loads(raw.decode("utf-8")), "func-patterns.json")
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in adapter.TOOLS}
    assert fragment["source"] == {"repo": "y637F9QQ2x/func-patterns", "ref": "1.0.1"}


def test_missing_plugin_still_lists_the_tools(tmp_path):
    plugins.configure(())
    registry = Registry(adapter.TOOLS, Config(allowed_roots=(str(tmp_path),), include_timing=False))
    path = write(tmp_path, "firmware.bin", CODE)
    assert registry.get(SCAN) is not None
    assert code(registry.dispatch(SCAN, {"path": path, "arch": "x86_64"})) == "plugin_unavailable"
    assert code(registry.dispatch(PARSE, {"path": write(tmp_path, "p.xml", PATTERN_XML.encode())})) \
        == "plugin_unavailable"
    assert registry.get(LIST) is not None
    assert code(registry.dispatch(LIST, {})) == "plugin_unavailable"


# ---------------------------------------------------------------------------
# conformance: every tool's output validates against its data_schema
# ---------------------------------------------------------------------------


def test_conformance_scan(fp_registry, code_file):
    spec = next(s for s in adapter.TOOLS if s.name == SCAN)
    result = fp_registry().dispatch(SCAN, {"path": code_file, "arch": "x86_64"})
    data = ok(result)
    StrictValidator(spec.data_schema).validate(data)  # the registry enforces this too; make it explicit
    assert data["total_hits"] >= 1 and data["hits"]["returned"] >= 1
    kinds = {item["action_kind"] for item in data["hits"]["items"]}
    assert "funcstart" in kinds
    starts = {item["start"] for item in data["hits"]["items"]}
    assert "0x2a" in starts  # the prologue is at offset 40 (0x28), its mark 2 puts the start at 0x2a


def test_conformance_parse(fp_registry, pattern_file):
    spec = next(s for s in adapter.TOOLS if s.name == PARSE)
    result = fp_registry().dispatch(PARSE, {"path": pattern_file})
    data = ok(result)
    StrictValidator(spec.data_schema).validate(data)
    assert data["total_patterns"] == 3
    kinds = [item["action_kind"] for item in data["patterns"]["items"]]
    assert kinds == ["funcstart", "possiblefuncstart", "codeboundary"]


def test_conformance_list(fp_registry):
    spec = next(s for s in adapter.TOOLS if s.name == LIST)
    result = fp_registry().dispatch(LIST, {"arch": "armv7"})
    data = ok(result)
    StrictValidator(spec.data_schema).validate(data)
    assert len(data["architectures"]) >= 20
    assert data["resolved"]["found"] is True and data["resolved"]["arch"] == "armv7"


# ---------------------------------------------------------------------------
# func-patterns.scan
# ---------------------------------------------------------------------------


def test_scan_reports_the_target_and_selection(fp_registry, code_file):
    data = ok(fp_registry().dispatch(SCAN, {"path": code_file, "arch": "x86_64"}))
    assert data["file"] == {"name": "firmware.bin", "size": len(CODE), "format": "raw", "base": "0x0"}
    assert data["architecture"] == {"arch": "x86_64", "language": "x86:LE:64:default", "compiler": "gcc",
                                     "language_from_setting": False, "has_arm_mode": False}
    assert "ghidra" in data["bundle"]["source"].lower() and data["bundle"]["commit"]
    selection = data["selection"]
    assert selection["matched"] is True and "x86/x86-64gcc_patterns.xml" in selection["files"]
    assert selection["patterns_loaded"] > 0 and selection["patterns_usable"] > 0
    assert selection["patterns_indexed"] > 0


def test_scan_adds_the_base_to_every_address(fp_registry, code_file):
    data = ok(fp_registry().dispatch(SCAN, {"path": code_file, "arch": "x86_64", "base": "0x400000"}))
    assert data["file"]["base"] == "0x400000"
    starts = {item["start"] for item in data["hits"]["items"]}
    assert hex(0x400000 + 0x2A) in starts


def test_scan_pages_the_hits(fp_registry, code_file):
    result = fp_registry().dispatch(SCAN, {"path": code_file, "arch": "x86_64", "limit": 1})
    data = ok(result)
    assert data["total_hits"] >= 2  # the prologue matches more than one bundled pattern
    page = data["hits"]
    assert page["returned"] == 1 and page["next_offset"] == 1 and page["truncated"] is True
    assert result["meta"]["truncated"] is True


def test_scan_rejects_an_unmapped_arch_without_a_language(fp_registry, code_file):
    result = fp_registry().dispatch(SCAN, {"path": code_file, "arch": "sparc"})
    assert code(result) == "invalid_input" and "not mapped" in result["error"]["message"]


def test_scan_accepts_a_language_override(fp_registry, code_file):
    data = ok(fp_registry().dispatch(SCAN, {"path": code_file, "arch": "sparc",
                                            "language_override": "sparc:BE:32:default"}))
    assert data["architecture"]["language"] == "sparc:BE:32:default"
    assert data["architecture"]["language_from_setting"] is True


def test_scan_warns_on_a_container_file(fp_registry, tmp_path):
    path = write(tmp_path, "mini.exe", b"MZ" + bytes(62) + PROLOGUE + bytes(range(200, 256)))
    result = fp_registry().dispatch(SCAN, {"path": path, "arch": "x86_64"})
    data = ok(result)
    assert data["file"]["format"] == "mz"
    # a DOS MZ stub is not a container the loader treats as pe/elf/macho, so no flat-image warning there;
    # a real PE would warn. Here we only confirm the scan still runs over the whole file.
    assert data["total_hits"] >= 1


# ---------------------------------------------------------------------------
# func-patterns.parse_pattern_file
# ---------------------------------------------------------------------------


def test_parse_reads_every_rule(fp_registry, pattern_file):
    data = ok(fp_registry().dispatch(PARSE, {"path": pattern_file}))
    assert data["file"]["name"] == "patterns.xml" and data["total_patterns"] == 3
    items = data["patterns"]["items"]
    funcstart = items[0]
    assert funcstart["action_kind"] == "funcstart" and funcstart["mark"] == 2 and funcstart["length"] == 5
    assert funcstart["after"] == "function" and funcstart["validcode_min"] == 3 and funcstart["validcode_max"] == 3
    assert funcstart["label"] == "prologue" and funcstart["noreturn"] is True and funcstart["thunk"] is True
    assert funcstart["section"] == "\\.text" and funcstart["align_mask"] == 3
    assert funcstart["contexts"] == [{"name": "TMode", "value": 1}] and funcstart["from_pair"] is False
    possible = items[1]
    assert possible["action_kind"] == "possiblefuncstart" and possible["from_pair"] is True
    assert possible["validcode_max"] == 5 and possible["validcode_min"] == -1
    assert items[2]["action_kind"] == "codeboundary"


def test_parse_pages_the_patterns(fp_registry, pattern_file):
    result = fp_registry().dispatch(PARSE, {"path": pattern_file, "limit": 1})
    page = ok(result)["patterns"]
    assert page["returned"] == 1 and page["total"] == 3 and page["next_offset"] == 1
    assert result["meta"]["truncated"] is True


def test_parse_rejects_a_non_patternlist(fp_registry, tmp_path):
    path = write(tmp_path, "wrong.xml", b"<patternconstraints></patternconstraints>")
    result = fp_registry().dispatch(PARSE, {"path": path})
    assert code(result) == "analysis_failed" and "patternlist" in result["error"]["message"]


def test_parse_rejects_malformed_xml(fp_registry, tmp_path):
    path = write(tmp_path, "broken.xml", b"<patternlist><pattern>")
    result = fp_registry().dispatch(PARSE, {"path": path})
    assert code(result) == "analysis_failed"


def test_parse_skips_bad_entries_with_counts(fp_registry, tmp_path):
    xml = ('<patternlist>\n'
           '<pattern><data>0x55</data><funcstart/></pattern>\n'
           '<pattern><data>0xzz</data><funcstart/></pattern>\n'  # a bad data byte: this entry is skipped
           '</patternlist>\n')
    path = write(tmp_path, "mixed.xml", xml.encode("utf-8"))
    data = ok(fp_registry().dispatch(PARSE, {"path": path}))
    assert data["total_patterns"] == 1
    assert any(item["reason"] == "entry skipped" and item["count"] == 1 for item in data["stats"])


# ---------------------------------------------------------------------------
# func-patterns.list_architectures
# ---------------------------------------------------------------------------


def test_list_without_an_arch(fp_registry):
    data = ok(fp_registry().dispatch(LIST, {}))
    assert data["resolved"] is None
    by_arch = {entry["arch"]: entry for entry in data["architectures"]}
    assert "x86_64" in by_arch and "armv7" in by_arch and "aarch64" in by_arch
    assert by_arch["x86_64"]["language"] == "x86:LE:64:default" and by_arch["x86_64"]["compiler_rule"] == "x86"
    assert by_arch["thumb2"]["alignment"] == 2
    tmode = {(rule["name"], rule["value"], rule["arch"]) for rule in by_arch["armv7"]["rules"]}
    assert ("TMode", 0, "armv7") in tmode and ("TMode", 1, "thumb2") in tmode


def test_list_resolves_a_windows_compiler(fp_registry):
    data = ok(fp_registry().dispatch(LIST, {"arch": "x86_64", "platform": "windows-x86_64"}))
    assert data["resolved"]["found"] is True and data["resolved"]["compiler"] == "windows"
    assert data["resolved"]["language_from_setting"] is False


def test_list_reports_an_unmapped_arch(fp_registry):
    result = fp_registry().dispatch(LIST, {"arch": "sparc"})
    data = ok(result)
    assert data["resolved"]["found"] is False and data["resolved"]["language"] is None
    assert data["resolved"]["rules"] is None
    assert any("not mapped" in warning for warning in result["warnings"])


def test_bad_arguments_are_rejected_by_the_schema(fp_registry, code_file):
    registry = fp_registry()
    assert code(registry.dispatch(SCAN, {"path": code_file, "arch": "X86_64"})) == "invalid_input"
    assert code(registry.dispatch(SCAN, {"path": code_file, "arch": "x86_64", "limit": 0})) == "invalid_input"
    assert code(registry.dispatch(LIST, {"arch": "has spaces"})) == "invalid_input"


# ---------------------------------------------------------------------------
# func-patterns.scan: more input shapes, selection and skip reporting
# ---------------------------------------------------------------------------


def test_scan_rejects_a_base_that_overruns_the_address_space(fp_registry, code_file):
    # base (as a 0x string, the only way to express a 64-bit value) plus the file size would wrap past 2**64
    result = fp_registry().dispatch(SCAN, {"path": code_file, "arch": "x86_64", "base": "0xffffffffffffffff"})
    assert code(result) == "invalid_input"
    assert "overruns the 64-bit address space" in result["error"]["message"]
    assert "pick a lower base" in result["error"]["message"]


def test_scan_warns_the_elf_is_read_as_a_flat_image(fp_registry, tmp_path):
    # a real ELF (not the DOS MZ stub of test_scan_warns_on_a_container_file) is a container the loader names,
    # so the scan warns that its hit addresses are base plus file offsets, not mapped virtual addresses
    elf = build_elf_header() + PROLOGUE + bytes(range(200, 256)) + bytes(40)
    path = write(tmp_path, "module.elf", elf)
    result = fp_registry().dispatch(SCAN, {"path": path, "arch": "x86_64"})
    data = ok(result)
    assert data["file"]["format"] == "elf"
    assert any("is a elf file" in warning and "flat image" in warning for warning in result["warnings"])
    assert data["total_hits"] >= 1  # the prologue is still matched over the whole file


def test_scan_skips_patterns_the_view_cannot_decode(fp_registry, code_file):
    # a Thumb-only view decodes no ARM-mode (TMode=0) patterns, so the bundled ARM patterns that set it are
    # loaded but not made usable: they are counted in skipped, never matched in the wrong mode
    data = ok(fp_registry().dispatch(SCAN, {"path": code_file, "arch": "thumb2"}))
    selection = data["selection"]
    assert selection["patterns_loaded"] > selection["patterns_usable"] > 0
    skipped = {item["reason"]: item["count"] for item in data["skipped"]}
    reason = next(r for r in skipped if "TMode=0" in r and "no architecture" in r)
    assert skipped[reason] == selection["patterns_loaded"] - selection["patterns_usable"]


def test_scan_warns_when_no_bundled_file_applies(fp_registry, code_file):
    # a compiler the constraint files never offer leaves nothing to match for this language
    result = fp_registry().dispatch(SCAN, {"path": code_file, "arch": "x86_64",
                                           "compiler_override": "nosuchcompiler"})
    data = ok(result)
    assert data["selection"]["files"] == [] and data["selection"]["patterns_loaded"] == 0
    assert data["total_hits"] == 0
    assert any("no bundled pattern file applies" in warning for warning in result["warnings"])


# ---------------------------------------------------------------------------
# func-patterns.scan: defensive core branches (stand-in core)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "make_bundle, fragment",
    [
        (lambda rb, er: SimpleNamespace(), "cannot be located in the checkout"),
        (lambda rb, er: SimpleNamespace(__file__="/pkg/bundle.py",
                                        __loader__=SimpleNamespace(get_data=lambda path: b""),
                                        load_bundle=lambda raw: None),
         "core package layout is unexpected"),
        (lambda rb, er: SimpleNamespace(__file__="/pkg/func_patterns/core/bundle.py",
                                        __loader__=SimpleNamespace(get_data=_unreadable),
                                        load_bundle=lambda raw: None),
         "cannot be read"),
        (lambda rb, er: SimpleNamespace(__file__=rb.__file__,
                                        __loader__=SimpleNamespace(get_data=lambda path: b"junk"),
                                        load_bundle=lambda raw: _raise(er.ParseError("the bundle JSON is corrupt"))),
         "is damaged"),
    ],
)
def test_scan_reports_an_unloadable_bundle(fp_registry, code_file, monkeypatch, make_bundle, fragment):
    registry = fp_registry()
    real_bundle = plugins.import_core("func-patterns", "func_patterns", "bundle")
    real_errors = plugins.import_core("func-patterns", "func_patterns", "errors")
    stand_in(monkeypatch, bundle=make_bundle(real_bundle, real_errors))
    result = registry.dispatch(SCAN, {"path": code_file, "arch": "x86_64"})
    assert code(result) == "plugin_unavailable" and fragment in result["error"]["message"]


def test_scan_warns_about_constraint_and_pattern_file_problems(fp_registry, code_file, monkeypatch):
    # the bundle loads for real; only its file selection is stood in, so the adapter walks a selection that
    # names a missing file, a file whose root is not a <patternlist> (skipped), and one with an unknown element
    registry = fp_registry()
    real_bundle = plugins.import_core("func-patterns", "func_patterns", "bundle")

    def pattern_texts(bundle, language, compiler):
        return real_bundle.BundleSelection(
            (("vendor/bad.xml", "<notpatternlist/>"),
             ("vendor/warns.xml", "<patternlist><mystery/></patternlist>")),
            ("gcc",), True, ("vendor: the constraints name gone.xml, which is not in the bundle",))

    fake = SimpleNamespace(__file__=real_bundle.__file__, __loader__=real_bundle.__loader__,
                           load_bundle=real_bundle.load_bundle, pattern_texts=pattern_texts)
    stand_in(monkeypatch, bundle=fake)
    result = registry.dispatch(SCAN, {"path": code_file, "arch": "x86_64"})
    data = ok(result)
    assert data["selection"]["patterns_loaded"] == 0 and data["total_hits"] == 0
    assert data["selection"]["files"] == ["vendor/bad.xml", "vendor/warns.xml"]
    warnings = result["warnings"]
    assert any("not in the bundle" in warning for warning in warnings)
    assert any("bad.xml" in warning and "skipped" in warning for warning in warnings)
    assert any("mystery" in warning for warning in warnings)


def test_scan_counts_unindexable_patterns_and_drops_stray_hits(fp_registry, code_file, monkeypatch):
    # a stand-in index/scan reports patterns it could not index, a search-cap warning and truncation, and a
    # hit for a pattern id the adapter never indexed (defensive): that hit is dropped, the real one is kept
    registry = fp_registry()
    real_scan = plugins.import_core("func-patterns", "func_patterns", "scan")
    seen = {}

    def build_index(patterns, *args, **kwargs):
        seen["pid"] = patterns[0].pid
        return real_scan.ScanIndex((), tuple(patterns), 0, 0, (("not indexable", 2),))

    def run_scan(readers, index, *, should_cancel=None, **kwargs):
        hits = (real_scan.Hit(seen["pid"], 0x2a, 0x28), real_scan.Hit(10 ** 9, 0x50, 0x50))
        return real_scan.ScanResult(hits, True, 101, (("padding bytes skipped", 0),),
                                    ("more than 7 matches; the scan stopped at 0x50",))

    stand_in(monkeypatch, scan=SimpleNamespace(build_index=build_index, scan=run_scan))
    result = registry.dispatch(SCAN, {"path": code_file, "arch": "x86_64"})
    data = ok(result)
    assert data["total_hits"] == 2 and data["hits"]["returned"] == 1  # the stray pid is dropped
    assert data["hits"]["items"][0]["pid"] == seen["pid"]
    assert data["truncated"] is True and result["meta"]["truncated"] is True
    assert {"reason": "not indexable", "count": 2} in data["skipped"]
    assert any("more than 7 matches" in warning for warning in result["warnings"])


def test_scan_times_out_while_loading_patterns(fp_registry, code_file, monkeypatch):
    registry = fp_registry()
    stand_in(monkeypatch, xmlsafe=SimpleNamespace(parse_xml=_spin_parse))
    result = registry.dispatch(SCAN, {"path": code_file, "arch": "x86_64"}, deadline=time.monotonic() + 0.3)
    assert code(result) == "timeout"


def test_scan_times_out_while_matching(fp_registry, code_file, monkeypatch):
    registry = fp_registry()
    real_scan = plugins.import_core("func-patterns", "func_patterns", "scan")
    index = SimpleNamespace(build_index=lambda patterns, *a, **k: real_scan.ScanIndex((), (), 0, 0, ()),
                            scan=_spin_scan)
    stand_in(monkeypatch, scan=index)
    result = registry.dispatch(SCAN, {"path": code_file, "arch": "x86_64"}, deadline=time.monotonic() + 0.3)
    assert code(result) == "timeout"


# ---------------------------------------------------------------------------
# func-patterns.parse_pattern_file: limits, defensive branches and cancellation
# ---------------------------------------------------------------------------


def test_parse_reports_a_pattern_file_limit(fp_registry, pattern_file, monkeypatch):
    registry = fp_registry()
    real_patterns = plugins.import_core("func-patterns", "func_patterns", "patterns")
    real_errors = plugins.import_core("func-patterns", "func_patterns", "errors")

    def load_pattern_list(node, source, budget=None, should_cancel=None):
        raise real_errors.LimitError("more than 100000 patterns in one file", source, 3)

    stand_in(monkeypatch, patterns=SimpleNamespace(LoadBudget=real_patterns.LoadBudget,
                                                   load_pattern_list=load_pattern_list))
    result = registry.dispatch(PARSE, {"path": pattern_file})
    assert code(result) == "limit_exceeded"
    assert "exceeds a pattern-file limit" in result["error"]["message"]
    assert "100000 patterns" in result["error"]["message"]


def test_parse_skips_a_pattern_without_an_action(fp_registry, pattern_file, monkeypatch):
    # load_pattern_list only yields patterns that carry an action, but the adapter guards against one that does
    # not (its strongest action is None); that pattern is skipped and never reaches the output
    registry = fp_registry()
    real_patterns = plugins.import_core("func-patterns", "func_patterns", "patterns")
    Pattern, MatchAction = real_patterns.Pattern, real_patterns.MatchAction
    actionless = Pattern(0, "vendor/x.xml", 1, b"\x55", b"\xff", 0, 8, 8, 0, 0, (), (), False)
    usable = Pattern(1, "vendor/x.xml", 2, b"\x55", b"\xff", 0, 8, 8, 0, 0, (), (MatchAction("funcstart"),), False)

    def load_pattern_list(node, source, budget=None, should_cancel=None):
        return real_patterns.PatternSet((actionless, usable), (), ())

    stand_in(monkeypatch, patterns=SimpleNamespace(LoadBudget=real_patterns.LoadBudget,
                                                   load_pattern_list=load_pattern_list))
    data = ok(registry.dispatch(PARSE, {"path": pattern_file}))
    assert data["total_patterns"] == 1
    items = data["patterns"]["items"]
    assert [item["pid"] for item in items] == [1] and items[0]["action_kind"] == "funcstart"


def test_parse_times_out_while_reading(fp_registry, pattern_file, monkeypatch):
    registry = fp_registry()
    stand_in(monkeypatch, xmlsafe=SimpleNamespace(parse_xml=_spin_parse))
    result = registry.dispatch(PARSE, {"path": pattern_file}, deadline=time.monotonic() + 0.3)
    assert code(result) == "timeout"
