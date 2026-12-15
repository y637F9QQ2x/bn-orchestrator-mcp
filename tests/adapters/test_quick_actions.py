"""quick-actions adapter tests (need a quick-actions checkout: see ``qa_registry`` below).

Every input is built in the test: instruction bytes, files written to ``tmp_path`` and
Binary Ninja-shaped variable references.  The tests that read real system binaries are
gated behind ``BN_ORCH_REAL_BINARIES`` and carry no coverage.
"""

from __future__ import annotations

import json
import os
import struct
import sys

import pytest
from jsonschema import Draft202012Validator

from bn_orchestrator import plugins
from bn_orchestrator.adapters import quick_actions
from bn_orchestrator.adapters.base import ToolSpec
from bn_orchestrator.config import Config
from bn_orchestrator.registry import Registry
from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REPO_ROOT, REQUIRE_PLUGINS
from realbin import requires_real_binaries

PLUGIN_ID = "quick-actions"
TOOL_NAMES = [
    "quick-actions.parse_value",
    "quick-actions.render_displays",
    "quick-actions.find_immediates",
    "quick-actions.plan_edit",
    "quick-actions.compute_nop_padding",
    "quick-actions.find_next_use",
]

# x86-64: sub rsp, 0x28 ; call rel32 0x5cf ; add rsp, 0x28  (the start of a typical MSVC entry stub)
ENTRY_STUB = bytes.fromhex("4883ec28" "e8cf050000" "4883c428")


@pytest.fixture
def qa_registry(tmp_path):
    """A registry of only this adapter's tools, with the real quick-actions core.

    Built from ``quick_actions.TOOLS`` rather than by discovery, so these tests do not depend on which
    other adapters exist.  A missing checkout skips (or fails on CI, with BN_ORCH_REQUIRE_PLUGINS).
    """
    manager = plugins.PluginManager(PLUGIN_ROOTS)
    if manager.package_dir(PLUGIN_ID) is None:
        message = f"plugin checkout not found: {PLUGIN_ID} (set BN_EXTENSIONS_PATH)"
        if REQUIRE_PLUGINS:
            pytest.fail(message)
        pytest.skip(message)
    plugins.configure(PLUGIN_ROOTS)
    config = Config(extension_paths=PLUGIN_ROOTS, allowed_roots=(FIXTURES_DIR, str(tmp_path)), include_timing=False)
    return Registry(quick_actions.TOOLS, config)


def call(registry, name, **arguments):
    return registry.dispatch(f"quick-actions.{name}", arguments)


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def error(result, code="invalid_input"):
    assert result["ok"] is False and result["data"] is None
    assert result["error"]["code"] == code, result["error"]
    return result["error"]["message"]


def write(tmp_path, name, content):
    path = tmp_path / name
    path.write_bytes(content)
    return str(path)


# ---------------------------------------------------------------------------
# tool specifications and the manifest
# ---------------------------------------------------------------------------


def test_tool_specs_are_valid():
    assert [spec.name for spec in quick_actions.TOOLS] == TOOL_NAMES
    for spec in quick_actions.TOOLS:
        assert isinstance(spec, ToolSpec)
        Draft202012Validator.check_schema(spec.input_schema)
        Draft202012Validator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert spec.input_schema["additionalProperties"] is False
        assert len(spec.name) <= 40 and spec.title[0].isupper()
    requirements = {spec.name: spec.requirement for spec in quick_actions.TOOLS}
    assert requirements["quick-actions.find_immediates"] == "raw_bytes"
    assert requirements["quick-actions.find_next_use"] == "bn_analysis"
    assert {requirements[name] for name in TOOL_NAMES if name.endswith(("parse_value", "render_displays", "plan_edit",
                                                                         "compute_nop_padding"))} == {"none"}


def test_manifest_lists_exactly_the_tools():
    path = os.path.join(REPO_ROOT, "bn_orchestrator", "manifest", "quick-actions.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    document = json.loads(raw.decode("utf-8"))
    assert document["plugin_id"] == PLUGIN_ID and document["package"] == "quick_actions"
    assert document["source"] == {"repo": "y637F9QQ2x/quick-actions", "ref": "1.0.3"}
    listed = [(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in document["tools"]]
    assert listed == [(spec.name, spec.requirement, spec.bn_sources) for spec in quick_actions.TOOLS]


def test_missing_plugin_still_lists_the_tools(tmp_path):
    registry = Registry(quick_actions.TOOLS, Config(allowed_roots=(str(tmp_path),), include_timing=False))
    path = write(tmp_path, "code.bin", ENTRY_STUB)
    arguments = {
        "parse_value": {"text": "1"},
        "render_displays": {"value": 1},
        "find_immediates": {"path": path, "file_offset": 0, "length": 4, "old_value": 40},
        "plan_edit": {"instruction_hex": "4883ec28", "old_value": 40},
        "compute_nop_padding": {"arch": "x86_64", "original_length": 2, "new_length": 1},
        "find_next_use": {"analysis": {"uses": [{"address": 1}]}, "address": 1},
    }
    for verb, args in arguments.items():
        assert registry.get(f"quick-actions.{verb}") is not None
        error(call(registry, verb, **args), "plugin_unavailable")


# ---------------------------------------------------------------------------
# quick-actions.parse_value
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text, hexa, dec",
    [
        ("0x1000+0x20", "0x1020", "4128"),
        ("1<<12", "0x1000", "4096"),
        ("-(0x80)", "-0x80", "-128"),
        ("'RIFF'", "0x52494646", "1380533830"),
        ("le'\\x7fELF'", "0x464c457f", "1179403647"),
        ("  0b1010_1010 ", "0xaa", "170"),
        ("~0xf", "-0x10", "-16"),
        ("0xffffffffffffffff", "0xffffffffffffffff", "18446744073709551615"),
    ],
)
def test_parse_value(qa_registry, text, hexa, dec):
    data = ok(call(qa_registry, "parse_value", text=text))
    assert data["evaluated"] is True and data["symbolic"] is None and data["input"] == text
    assert data["value"] == {"hex": hexa, "dec": dec}
    assert data["formats"]["hex"] == hexa and data["formats"]["dec"] == dec


def test_parse_value_formats_and_twos_complement(qa_registry):
    data = ok(call(qa_registry, "parse_value", text="-1"))
    assert data["formats"] == {"hex": "-0x1", "dec": "-1", "bin": "-0b1", "oct": "-0o1",
                               "unsigned_64_hex": "0xffffffffffffffff"}


def test_parse_value_returns_symbolic_expressions_for_binary_ninja(qa_registry):
    result = call(qa_registry, "parse_value", text="memcpy + beef")
    data = ok(result)
    assert data["evaluated"] is False and data["value"] is None and data["formats"] is None
    assert data["symbolic"] == {"expression": "memcpy + beef", "names": ["memcpy", "beef"], "hex_word_names": ["beef"]}
    assert any("hexadecimal" in item for item in result["warnings"])


def test_parse_value_quotes_names_binary_ninja_cannot_read_bare(qa_registry):
    data = ok(call(qa_registry, "parse_value", text=".text+16"))
    assert data["symbolic"]["expression"] == '".text" + 0x10' and data["symbolic"]["hex_word_names"] == []


@pytest.mark.parametrize(
    "text, fragment",
    [
        ("0x", "not a value Edit Constant accepts"),  # garbage
        ("   ", "no value was entered"),  # empty after stripping
        ("1/0", "division by zero"),
        ("0x10000000000000000", "outside the 64-bit range"),
        ("(1+2", "no matching"),  # truncated expression
        ("007", "leading zeros"),
        ("memcpy << 2", "cannot be combined with symbol names"),
    ],
)
def test_parse_value_rejects_bad_text(qa_registry, text, fragment):
    assert fragment in error(call(qa_registry, "parse_value", text=text))


def test_parse_value_schema_bounds(qa_registry):
    assert "$.text" in error(call(qa_registry, "parse_value", text="1" * 257))
    error(call(qa_registry, "parse_value", text=""))
    error(call(qa_registry, "parse_value"))


# ---------------------------------------------------------------------------
# quick-actions.render_displays
# ---------------------------------------------------------------------------


def displays_of(data):
    return {row["display"]: row for row in data["displays"]}


def test_render_displays_character_constant(qa_registry):
    result = call(qa_registry, "render_displays", value="0x41424344", size=4)
    data = ok(result)
    rows = displays_of(data)
    assert len(rows) == 15
    assert rows["char"]["text"] == "'ABCD'" and rows["inverted_char"]["text"] == "'DCBA'"
    assert rows["complement_hex"]["applies"] is False and rows["complement_hex"]["text"] is None
    assert rows["signed"]["bn_display_type"] == "SignedDecimalDisplayType"
    assert rows["signed_octal"]["in_cycle"] is False and rows["hex"]["in_cycle"] is True
    assert rows["enum"]["applies"] is False and rows["pointer"]["text"] == "pointer 0x41424344"
    assert data["current"] == {"display": "default", "text": "0x41424344"}
    # default 0x41424344 = hex, so the cycle moves on past hex and signed_hex (same text) to signed decimal
    assert data["cycle"]["next"] == {"display": "signed", "text": "1094861636"}
    assert data["cycle"]["previous"]["display"] == "float"
    assert data["size"] == 4 and data["size_guessed"] is False and data["cycle"]["custom"] is False
    assert data["bool"] == {"is_bool": False, "name": None, "text": "0x41424344", "enum_type": "QA_BOOL"}
    assert result["warnings"] == []


def test_render_displays_negative_byte_from_current_display(qa_registry):
    data = ok(call(qa_registry, "render_displays", value=-8, size=1, current="signed_hex"))
    rows = displays_of(data)
    assert rows["hex"]["text"] == "0xf8" and rows["signed_hex"]["text"] == "-0x8"
    assert rows["complement_hex"]["text"] == "~0x7" and rows["float"]["applies"] is False
    assert data["current"] == {"display": "signed_hex", "text": "-0x8"}
    assert data["cycle"]["next"]["display"] == "signed" and data["cycle"]["previous"]["display"] == "hex"


def test_render_displays_bool_and_guessed_size(qa_registry):
    result = call(qa_registry, "render_displays", value="1")
    data = ok(result)
    assert data["bool"] == {"is_bool": True, "name": "TRUE", "text": "TRUE", "enum_type": "QA_BOOL"}
    assert displays_of(data)["enum"]["text"] == "TRUE"
    assert data["size"] == 4 and data["size_guessed"] is True
    assert any("size is unknown" in item for item in result["warnings"])
    assert ok(call(qa_registry, "render_displays", value="0x100000000"))["size"] == 8


def test_render_displays_custom_order(qa_registry):
    result = call(qa_registry, "render_displays", value="0x41", size=1, order=["HEX", "char", "bogus", 7 * "x"])
    data = ok(result)
    assert data["cycle"]["order"] == ["hex", "char"] and data["cycle"]["custom"] is True
    assert data["cycle"]["next"] == {"display": "char", "text": "'A'"}
    assert displays_of(data)["signed"]["in_cycle"] is False
    assert any("bogus" in item for item in result["warnings"])


def test_render_displays_when_no_display_changes_the_text(qa_registry):
    result = call(qa_registry, "render_displays", value="0x10", size=4, order=["hex"], shown="0x10")
    data = ok(result)
    assert data["cycle"]["next"] == {"display": None, "text": None}
    assert data["cycle"]["previous"] == {"display": None, "text": None}
    assert any("no display of the cycle" in item for item in result["warnings"])


@pytest.mark.parametrize(
    "arguments, fragment",
    [
        ({"value": "abc def"}, "value is not a valid value"),
        ({"value": "memcpy"}, "names the symbol"),
        ({"value": "1", "order": ["nothing", "known"]}, "order: the display cycle names no known display"),
        ({"value": "1", "size": 3}, "$.size"),
        ({"value": "1", "current": "sideways"}, "$.current"),
        ({"value": 1.5}, "$.value"),
        ({"value": 1 << 60}, "$.value"),
    ],
)
def test_render_displays_rejects_bad_arguments(qa_registry, arguments, fragment):
    assert fragment in error(call(qa_registry, "render_displays", **arguments))


def test_symbolic_values_point_to_parse_value(qa_registry):
    result = call(qa_registry, "render_displays", value="sub_401000+4")
    assert result["error"]["details"] == {"argument": "value", "expression": "sub_401000 + 0x4"}


# ---------------------------------------------------------------------------
# quick-actions.plan_edit
# ---------------------------------------------------------------------------


def test_plan_edit_in_place(qa_registry):
    result = call(qa_registry, "plan_edit", instruction_hex="4883ec28", old_value="0x28", new_value="0x48")
    data = ok(result)
    assert data["instruction"] == {"hex": "4883ec28", "size": 4, "truncated": False}
    assert data["file_offset"] is None and data["byteorder"] == "little" and data["verified"] is False
    assert data["old_value"] == {"hex": "0x28", "dec": "40"} and data["new_value"] == {"hex": "0x48", "dec": "72"}
    assert data["fields"] == [{"offset": 3, "width": 1, "bytes_hex": "28", "unsigned": {"hex": "0x28", "dec": "40"},
                               "signed": {"hex": "0x28", "dec": "40"}, "fits_new_value": True}]
    assert data["candidates"] == [{"bytes_hex": "4883ec48", "changed_offset": 3, "changed_length": 1}]
    assert data["unchanged"] is False
    assert any("not verified by disassembly" in item for item in result["warnings"])


def test_plan_edit_sign_extended_field(qa_registry):
    # add rsp, -0x10 is 48 83 c4 f0: the byte f0 also reads as 0xfffffffffffffff0 at 64 bits
    data = ok(call(qa_registry, "plan_edit", instruction_hex="4883c4f0", old_value="0xfffffffffffffff0",
                   new_value=-0x20, size=8))
    assert data["fields"][0]["signed"] == {"hex": "-0x10", "dec": "-16"}
    assert data["candidates"][0]["bytes_hex"] == "4883c4e0"


def test_plan_edit_without_new_value_lists_fields(qa_registry):
    result = call(qa_registry, "plan_edit", instruction_hex=ENTRY_STUB[4:9].hex(), old_value="0x5cf")
    data = ok(result)
    assert data["new_value"] is None and data["candidates"] == []
    assert [(item["offset"], item["width"]) for item in data["fields"]] == [(1, 4), (1, 2)]
    assert all(item["fits_new_value"] is None for item in data["fields"])
    assert any("several fields hold the value" in item for item in result["warnings"])
    assert not any("not verified" in item for item in result["warnings"])


def test_plan_edit_value_too_wide_for_the_field(qa_registry):
    result = call(qa_registry, "plan_edit", instruction_hex="4883ec28", old_value=40, new_value="0x12345")
    data = ok(result)
    assert data["fields"][0]["fits_new_value"] is False and data["candidates"] == []
    assert any("re-assemble" in item for item in result["warnings"])


def test_plan_edit_unchanged_value(qa_registry):
    result = call(qa_registry, "plan_edit", instruction_hex="4883c4f0", old_value="0xf0", new_value=-16, size=1)
    data = ok(result)
    assert data["unchanged"] is True and data["candidates"] == []
    assert any("same quantity" in item for item in result["warnings"])


def test_plan_edit_value_not_byte_aligned(qa_registry):
    # AArch64 movz w0, #0x1234 (0x52824680): the immediate sits in bits 5-20
    result = call(qa_registry, "plan_edit", instruction_hex="80468252", old_value="0x1234", new_value="0x10")
    data = ok(result)
    assert data["fields"] == [] and data["candidates"] == []
    assert any("bit field" in item for item in result["warnings"])


def test_plan_edit_big_endian(qa_registry):
    # PowerPC li r3, 0x1234 is 38 60 12 34 in big-endian memory order
    data = ok(call(qa_registry, "plan_edit", instruction_hex="38601234", old_value="0x1234", new_value="0x4321",
                   byteorder="big"))
    assert data["byteorder"] == "big" and data["fields"][0]["offset"] == 2
    assert data["candidates"][0]["bytes_hex"] == "38604321"


@pytest.mark.parametrize(
    "arguments, fragment",
    [
        ({"instruction_hex": "", "old_value": 1}, "instruction_hex is empty"),
        ({"instruction_hex": "4883e", "old_value": 1}, "$.instruction_hex"),  # truncated hex
        ({"instruction_hex": "zz", "old_value": 1}, "$.instruction_hex"),  # garbage
        ({"instruction_hex": "90" * 65, "old_value": 1}, "$.instruction_hex"),
        ({"instruction_hex": "90", "old_value": "nonsense value"}, "old_value is not a valid value"),
        ({"instruction_hex": "90", "old_value": 1, "new_value": "memcpy"}, "new_value names the symbol"),
        ({"instruction_hex": "90", "old_value": 1, "byteorder": "middle"}, "$.byteorder"),
        ({"instruction_hex": "90"}, "old_value"),
    ],
)
def test_plan_edit_rejects_bad_arguments(qa_registry, arguments, fragment):
    assert fragment in error(call(qa_registry, "plan_edit", **arguments))


class StandInImmediate:
    """Replaces the immediate module to reach the adapter's core-error translation deterministically."""

    def __init__(self, real, errors):
        self._real = real
        self._errors = errors

    def __getattr__(self, name):
        return getattr(self._real, name)

    def find_immediate_fields(self, *args, **kwargs):
        raise self._errors.ParseError("the instruction is empty")


def test_core_errors_become_input_errors(qa_registry, monkeypatch):
    real_import = plugins.import_core
    real = real_import(PLUGIN_ID, "quick_actions", "immediate")
    errors = real_import(PLUGIN_ID, "quick_actions", "errors")

    def import_core(plugin_id, pkg, module=""):
        if module == "immediate":
            return StandInImmediate(real, errors)
        return real_import(plugin_id, pkg, module)

    monkeypatch.setattr(plugins, "import_core", import_core)
    message = error(call(qa_registry, "plan_edit", instruction_hex="90", old_value=1))
    assert message == "the instruction bytes cannot be searched: the instruction is empty"


def test_plan_edit_new_value_stored_as_the_same_bytes(qa_registry):
    # f0 sign-extends to -0x10: with size 4, 0xf0 and -0x10 differ, yet the 1-byte field stores both as f0
    result = call(qa_registry, "plan_edit", instruction_hex="4883c4f0", old_value="0xf0", new_value=-16, size=4)
    data = ok(result)
    assert data["unchanged"] is False and data["candidates"] == [] and data["fields"][0]["fits_new_value"] is True
    assert any("stored as the same bytes" in item for item in result["warnings"])
    assert not any("wide enough for -0x10; the plugin would re-assemble" in item for item in result["warnings"])


@pytest.mark.parametrize("size", [0, 1, 2, 4, 8])
def test_plan_edit_same_bytes_warning_never_suggests_a_size_that_cannot_help(qa_registry, size):
    # size only decides `unchanged`; it never reaches the field search, so retrying with another size changes nothing
    result = call(qa_registry, "plan_edit", instruction_hex="b8f0", old_value="0xfffffff0", new_value="0xf0", size=size)
    data = ok(result)
    assert data["unchanged"] is False and data["candidates"] == []
    same = [item for item in result["warnings"] if "stored as the same bytes" in item]
    assert same and not any("pass size" in item for item in same)
    assert "re-assemble" in same[0]


def substitute_core(monkeypatch, module_name, **overrides):
    """Replace attributes of one core module, to reach defensive branches the real core never triggers."""
    real_import = plugins.import_core
    real = real_import(PLUGIN_ID, "quick_actions", module_name)

    class StandIn:
        def __getattr__(self, name):
            return overrides[name] if name in overrides else getattr(real, name)

    def import_core(plugin_id, pkg, module=""):
        return StandIn() if module == module_name else real_import(plugin_id, pkg, module)

    monkeypatch.setattr(plugins, "import_core", import_core)
    return real


def test_a_candidate_equal_to_the_original_is_never_reported(qa_registry, monkeypatch):
    substitute_core(monkeypatch, "immediate", plan_immediate_edit=lambda instruction, *a, **k: (bytes(instruction),))
    result = call(qa_registry, "plan_edit", instruction_hex="4883ec28", old_value="0x28", new_value="0x48")
    data = ok(result)
    assert data["candidates"] == [] and not any("not verified" in item for item in result["warnings"])


def test_a_symbolic_value_without_names_still_reports(qa_registry, monkeypatch):
    real = plugins.import_core(PLUGIN_ID, "quick_actions", "expression")

    def parse(text):
        raise real.SymbolicExpression("symbolic", "sym + 0x1", ())

    substitute_core(monkeypatch, "expression", parse_int_expression=parse)
    message = error(call(qa_registry, "render_displays", value="sym+1"))
    assert "names the symbol 'sym + 0x1'" in message


# ---------------------------------------------------------------------------
# quick-actions.find_immediates (raw_bytes)
# ---------------------------------------------------------------------------


def test_find_immediates_reads_the_file(qa_registry, tmp_path):
    path = write(tmp_path, "code.bin", b"\xcc" * 16 + ENTRY_STUB)
    result = call(qa_registry, "find_immediates", path=path, file_offset=16, length=4, old_value="0x28", new_value=8)
    data = ok(result)
    assert data["file_offset"] == 16 and data["instruction"]["hex"] == "4883ec28"
    assert data["candidates"] == [{"bytes_hex": "4883ec08", "changed_offset": 3, "changed_length": 1}]
    assert result["meta"]["bytes_read"] == 16 + len(ENTRY_STUB)
    assert result["meta"]["inputs"][0]["name"] == "code.bin"


def test_find_immediates_on_the_bundled_pe(qa_registry, tiny_pe):
    # tiny_pe.bin's code is "xor eax, eax; ret" (31 c0 c3) at file offset 0x200: it holds no constant 0x28
    result = call(qa_registry, "find_immediates", path=tiny_pe, file_offset=0x200, length=3, old_value="0x28")
    data = ok(result)
    assert data["instruction"]["hex"] == "31c0c3" and data["fields"] == []
    assert any("bit field" in item for item in result["warnings"])


def test_find_immediates_any_format_is_just_bytes(qa_registry, tmp_path):
    path = write(tmp_path, "x.elf", b"\x7fELF" + bytes([2, 1, 1]) + bytes(57))
    data = ok(call(qa_registry, "find_immediates", path=path, file_offset=0, length=4, old_value="le'\\x7fELF'"))
    assert data["fields"][0] == {"offset": 0, "width": 4, "bytes_hex": "7f454c46",
                                 "unsigned": {"hex": "0x464c457f", "dec": "1179403647"},
                                 "signed": {"hex": "0x464c457f", "dec": "1179403647"}, "fits_new_value": None}


def test_find_immediates_truncated_file(qa_registry, tmp_path):
    path = write(tmp_path, "short.bin", ENTRY_STUB[:6])
    message = error(call(qa_registry, "find_immediates", path=path, file_offset=4, length=5, old_value="0x5cf"))
    assert "truncated at file_offset 4: 5 bytes were asked for but only 2 remain" in message


def test_find_immediates_offset_beyond_the_file(qa_registry, tmp_path):
    path = write(tmp_path, "code.bin", ENTRY_STUB)
    result = call(qa_registry, "find_immediates", path=path, file_offset=len(ENTRY_STUB), length=1, old_value=1)
    assert "beyond the end of code.bin (13 bytes)" in error(result)
    assert result["error"]["details"] == {"file_size": 13}


def test_find_immediates_empty_file(qa_registry, tmp_path):
    path = write(tmp_path, "empty.bin", b"")
    assert "beyond the end" in error(call(qa_registry, "find_immediates", path=path, file_offset=0, length=1,
                                          old_value=0))


def test_find_immediates_input_errors(qa_registry, tmp_path):
    path = write(tmp_path, "code.bin", ENTRY_STUB)
    error(call(qa_registry, "find_immediates", path=path, file_offset=0, length=65, old_value=1))
    error(call(qa_registry, "find_immediates", path=path, file_offset=0, length=0, old_value=1))
    error(call(qa_registry, "find_immediates", path=path, file_offset=-1, length=1, old_value=1))
    error(call(qa_registry, "find_immediates", path=str(tmp_path / "missing.bin"), file_offset=0, length=1,
               old_value=1), "file_not_found")
    assert "old_value is not a valid value" in error(call(qa_registry, "find_immediates", path=path, file_offset=0, length=4,
                                   old_value="garbage!"))


# ---------------------------------------------------------------------------
# quick-actions.compute_nop_padding
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "arch, original, new, padding",
    [
        ("x86_64", 7, 2, "0f1f440000"),
        ("amd64", 12, 1, "660f1f840000000000" "6690"),
        ("aarch64", 12, 4, "1f2003d5" * 2),
        ("rv64gc", 10, 4, "13000000" "0100"),
        ("ppc", 8, 4, "60000000"),
    ],
)
def test_compute_nop_padding(qa_registry, arch, original, new, padding):
    data = ok(call(qa_registry, "compute_nop_padding", arch=arch, original_length=original, new_length=new))
    assert data["padding"]["hex"] == padding and data["padding"]["size"] == original - new
    assert data["gap"] == original - new and data["arch"] == arch
    assert data["encoding"]["reference"]


def test_compute_nop_padding_encoding_details(qa_registry):
    data = ok(call(qa_registry, "compute_nop_padding", arch="rv32gc", original_length=4, new_length=2))
    assert data["encoding"] == {"unit_hex": "13000000", "short_hex": "0100", "multibyte_hex": [],
                                "reference": "RISC-V Unprivileged ISA: NOP (ADDI x0, x0, 0) 0x00000013; C.NOP 0x0001"}


def test_compute_nop_padding_equal_lengths_need_no_known_arch(qa_registry):
    data = ok(call(qa_registry, "compute_nop_padding", arch="z80", original_length=3, new_length=3))
    assert data["padding"] == {"hex": "", "size": 0, "truncated": False} and data["encoding"] is None


def test_compute_nop_padding_full_gap_is_returned(qa_registry):
    data = ok(call(qa_registry, "compute_nop_padding", arch="x86", original_length=4096, new_length=0))
    assert data["padding"]["size"] == 4096 and data["padding"]["truncated"] is False


@pytest.mark.parametrize(
    "arch, original, new, fragment",
    [
        ("z80", 4, 2, "no NOP encoding is known for architecture 'z80'; known architectures: aarch64"),
        ("x86_64", 2, 4, "is longer than the original"),
        ("x86_64", 5000, 0, "exceeds the 4096-byte padding limit"),
        ("aarch64", 7, 4, "cannot be filled with 4-byte NOPs"),
    ],
)
def test_compute_nop_padding_rejects_impossible_requests(qa_registry, arch, original, new, fragment):
    result = call(qa_registry, "compute_nop_padding", arch=arch, original_length=original, new_length=new)
    assert fragment in error(result)


def test_compute_nop_padding_lists_known_architectures(qa_registry):
    result = call(qa_registry, "compute_nop_padding", arch="sparc", original_length=8, new_length=4)
    assert "x86_64" in result["error"]["details"]["known_architectures"]


# ---------------------------------------------------------------------------
# quick-actions.find_next_use (bn_analysis)
# ---------------------------------------------------------------------------

USES = [  # bn_var_refs rows: va and ref_id, out of order, two uses at 0x1010 (x = x + 1)
    {"address": "0x1010", "expr": 9},
    {"address": "0x1000", "expr": 3},
    {"address": "0x1010", "expr": 7},
    {"address": 4128, "expr": 12},
]


def next_use(registry, uses=None, **arguments):
    analysis = {"uses": USES if uses is None else uses, "variable": "rax_1"}
    return call(registry, "find_next_use", analysis=analysis, **arguments)


def test_find_next_use_by_address(qa_registry):
    result = next_use(qa_registry, address="0x1000")
    data = ok(result)
    assert data["found"] is True and data["order"] == "address" and data["from"] == "0x1000"
    assert data["target"] == {"address": "0x1010", "expr": 7, "line": None}
    assert data["position"] == 2 and data["total"] == 4 and data["wrapped"] is False
    assert data["variable"] == "rax_1" and data["forward"] is True
    assert result["meta"]["analysis_source"] == "caller_supplied"


def test_find_next_use_steps_through_uses_at_one_address(qa_registry):
    data = ok(next_use(qa_registry, address="0x1010", expr=7))
    assert data["target"] == {"address": "0x1010", "expr": 9, "line": None} and data["position"] == 3


def test_find_next_use_backward_wraps(qa_registry):
    data = ok(next_use(qa_registry, address="0x1000", forward=False))
    assert data["target"]["address"] == "0x1020" and data["wrapped"] is True and data["position"] == 4


def test_find_next_use_without_wrap(qa_registry):
    result = next_use(qa_registry, address="0x1020", wrap=False)
    data = ok(result)
    assert data["found"] is False and data["target"] is None and data["position"] is None
    assert any("no later use in the supplied data" in item for item in result["warnings"])


def test_find_next_use_in_il_text_order(qa_registry):
    # HLIL lines follow structured control flow, not addresses: 0x1040 is printed before 0x1008
    uses = [
        {"address": "0x1008", "expr": 2, "line": 5},
        {"address": "0x1040", "expr": 8, "line": 3},
        {"address": "0x1020", "expr": 4, "line": 7},
    ]
    data = ok(next_use(qa_registry, uses=uses, address="0x1040"))
    assert data["order"] == "lines"
    assert data["target"] == {"address": "0x1008", "expr": 2, "line": 5}
    data = ok(next_use(qa_registry, uses=uses, address="0x9999", line=6, forward=False))
    assert data["target"]["address"] == "0x1008"


def test_find_next_use_falls_back_to_addresses(qa_registry):
    uses = [{"address": "0x1008", "line": 5}, {"address": "0x1040", "line": 3}]
    result = next_use(qa_registry, uses=uses, address="0x1010")
    data = ok(result)
    assert data["order"] == "address" and data["target"] == {"address": "0x1040", "expr": None, "line": None}
    assert any("no line was given" in item for item in result["warnings"])
    mixed = [{"address": "0x1008", "line": 5}, {"address": "0x1040"}]
    result = next_use(qa_registry, uses=mixed, address="0x1008")
    assert ok(result)["order"] == "address"
    assert any("only some uses carry a line" in item for item in result["warnings"])


def test_find_next_use_single_use_goes_nowhere(qa_registry):
    result = call(qa_registry, "find_next_use", analysis={"uses": [{"address": "0x1000"}]}, address="0x1000")
    data = ok(result)
    assert data["found"] is False and data["total"] == 1 and data["variable"] is None
    assert any("the variable has no other use in the supplied data" in item for item in result["warnings"])
    result = call(qa_registry, "find_next_use", analysis={"uses": [{"address": 1}], "variable": ""}, address=1)
    assert any(item.startswith("the variable has no other use") for item in result["warnings"])


def test_find_next_use_visits_every_use_of_one_line_without_expr(qa_registry):
    # two uses printed on IL line 3 without ref_ids must both be reachable, in address order within the line
    uses = [{"address": "0x1008", "line": 3}, {"address": "0x1000", "line": 3}, {"address": "0x1010", "line": 5}]
    data = ok(next_use(qa_registry, uses=uses, address="0x1010"))
    assert data["total"] == 3 and data["order"] == "lines"
    assert data["target"] == {"address": "0x1000", "expr": None, "line": 3} and data["wrapped"] is True
    data = ok(next_use(qa_registry, uses=uses, address="0x1010", forward=False))
    assert data["target"] == {"address": "0x1008", "expr": None, "line": 3} and data["position"] == 2


def test_find_next_use_reports_ignored_cursor_arguments(qa_registry):
    result = next_use(qa_registry, address="0x1000", expr=99)
    assert ok(result)["target"]["address"] == "0x1010"
    assert any("expr 99 is not the expr of a supplied use" in item for item in result["warnings"])
    mixed = [{"address": "0x1008", "line": 5}, {"address": "0x1040"}]
    result = next_use(qa_registry, uses=mixed, address="0x1008", line=2)
    assert ok(result)["order"] == "address"
    assert any("line was ignored" in item for item in result["warnings"])


def test_find_next_use_reports_line_ignored_when_no_use_carries_a_line(qa_registry):
    uses = [{"address": "0x1000"}, {"address": "0x1010"}]
    result = next_use(qa_registry, uses=uses, address="0x2000", line=5)
    assert ok(result)["order"] == "address"
    assert any("line was ignored" in item for item in result["warnings"])
    result = next_use(qa_registry, uses=uses, address="0x1000")
    assert not any("line was ignored" in item for item in result["warnings"])


@pytest.mark.parametrize(
    "analysis, fragment",
    [
        ({"uses": []}, "$.analysis.uses"),  # empty input
        ({"uses": [{"address": "main"}]}, "$.analysis.uses[0].address"),  # garbage address
        ({"uses": [{"expr": 1}]}, "$.analysis.uses[0]"),  # truncated row
        ({"uses": [{"address": 1}], "functions": []}, "$.analysis"),  # undeclared data
    ],
)
def test_find_next_use_rejects_malformed_analysis(qa_registry, analysis, fragment):
    assert fragment in error(call(qa_registry, "find_next_use", analysis=analysis, address=1))


# ---------------------------------------------------------------------------
# real system binaries (opt-in: BN_ORCH_REAL_BINARIES=1; never on CI)
# ---------------------------------------------------------------------------


def entry_offset(data):
    """File offset of a PE image's entry point (minimal header walk for the smoke test only)."""
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    count, optional_size = struct.unpack_from("<H", data, pe + 6)[0], struct.unpack_from("<H", data, pe + 20)[0]
    entry = struct.unpack_from("<I", data, pe + 24 + 16)[0]
    table = pe + 24 + optional_size
    for index in range(count):
        _, virtual_size, address, raw_size, raw_pointer = struct.unpack_from("<8sIIII", data, table + 40 * index)
        if address <= entry < address + max(virtual_size, raw_size):
            return entry - address + raw_pointer
    raise AssertionError("the entry point is in no section")


def system32(name):
    return os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", name)


@requires_real_binaries
@pytest.mark.real_binaries
@pytest.mark.skipif(sys.platform != "win32", reason="reads Windows system binaries")
@pytest.mark.parametrize("name", ["notepad.exe", "cmd.exe"])
def test_real_entry_stub(qa_registry, name):
    path = system32(name)
    if not os.path.isfile(path):
        pytest.skip(f"{path} not found")
    with open(path, "rb") as handle:
        data = handle.read()
    offset = entry_offset(data)
    registry = Registry(quick_actions.TOOLS, Config(extension_paths=PLUGIN_ROOTS,
                                                     allowed_roots=(os.path.dirname(path),), include_timing=False))
    stub = data[offset : offset + 4]
    if stub[:3] != b"\x48\x83\xec":  # sub rsp, imm8 -- the MSVC x64 entry stub of these images
        pytest.skip(f"{name} does not start with sub rsp, imm8 on this machine")
    result = call(registry, "find_immediates", path=path, file_offset=offset, length=4, old_value=stub[3],
                  new_value=stub[3] + 0x10)
    found = ok(result)
    assert result["meta"]["inputs"][0]["format"] == "pe" and result["meta"]["bytes_read"] == len(data)
    assert found["fields"][0]["offset"] == 3 and found["fields"][0]["width"] == 1
    assert found["candidates"][0]["bytes_hex"] == (stub[:3] + bytes([stub[3] + 0x10])).hex()
    absent = ok(call(registry, "find_immediates", path=path, file_offset=offset, length=4, old_value="0x12345678"))
    assert absent["fields"] == [] and absent["candidates"] == []
