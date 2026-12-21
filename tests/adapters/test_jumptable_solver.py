"""jumptable-solver adapter tests (need a jumptable-solver checkout: see the plugin_registry fixture).

None of the tools reads a file: decode_table and parse_idiom are 'none' and validate_targets is
'bn_analysis', so the fixtures are tiny switch tables built in memory with int.to_bytes (no compiler
output, no third-party code), modelled on the plugin's own tests/tables.py.
"""

from __future__ import annotations

import json
import os
from types import SimpleNamespace

import pytest
from conftest import PLUGIN_ROOTS, REQUIRE_PLUGINS

from bn_orchestrator import plugins
from bn_orchestrator.adapters import jumptable_solver as adapter
from bn_orchestrator.adapters.base import BN_ANALYSIS, NONE, StrictValidator, ToolSpec
from bn_orchestrator.config import Config
from bn_orchestrator.errors import InputError
from bn_orchestrator.manifest import validate_fragment
from bn_orchestrator.registry import Registry

DECODE = "jumptable-solver.decode_table"
PARSE = "jumptable-solver.parse_idiom"
VALIDATE = "jumptable-solver.validate_targets"

X64 = {"name": "x86_64", "address_size": 8, "big_endian": False, "alignment": 1}
ARM = {"name": "armv7", "address_size": 4, "big_endian": False, "alignment": 4}
THUMB = {"name": "thumb2", "address_size": 4, "big_endian": False, "alignment": 2}


def pack(value: int, size: int, *, big: bool = False, signed: bool = False) -> bytes:
    return value.to_bytes(size, "big" if big else "little", signed=signed)


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def code(result) -> str:
    assert result["ok"] is False and result["data"] is None
    return result["error"]["code"]


def stand_in(monkeypatch, module_name: str, make):
    """Replace one jumptable_solver.core module (the rest stay real) to reach the adapter defensive branches.

    Mirrors tests/adapters/test_go_recover.py's stand_in_recover: import_core returns make(real) for the named
    module and the real module for everything else, so the adapter still builds its idiom, byte reader and
    segment map for real and only the decode/validate step is swapped for one that raises.
    """
    real_import = plugins.import_core
    real = real_import("jumptable-solver", "jumptable_solver", module_name)

    def fake(plugin_id, pkg, module=""):
        if module == module_name:
            return make(real)
        return real_import(plugin_id, pkg, module)

    monkeypatch.setattr(plugins, "import_core", fake)
    return real


@pytest.fixture
def reg(plugin_registry):
    return plugin_registry("jumptable-solver")


def _min_args(name: str) -> dict:
    if name == DECODE:
        return {"idiom_text": "table=0x1000 count=1 size=4 kind=absolute", "table_bytes": "00000000", "arch": X64}
    if name == PARSE:
        return {"idiom_text": "table=0x1000 count=1", "arch": X64}
    return {"analysis": {"segments": [{"start": "0x1000", "end": "0x2000", "executable": True}]},
            "idiom": {"table": "0x2000", "count": 1, "entry_size": 8, "kind": "absolute"}, "targets": ["0x1000"]}


# ---------------------------------------------------------------------------
# the specs and the manifest
# ---------------------------------------------------------------------------


def test_tool_specs_are_valid_and_documented():
    names = [spec.name for spec in adapter.TOOLS]
    assert names == [DECODE, PARSE, VALIDATE]
    for spec in adapter.TOOLS:
        assert isinstance(spec, ToolSpec) and spec.plugin == "jumptable-solver" and len(spec.name) <= 63
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) >= set(spec.data_schema.get("properties", {}))
        assert spec.input_schema["additionalProperties"] is False
        for argument in spec.input_schema["properties"].values():
            assert argument["description"].strip()
        expected = BN_ANALYSIS if spec.name == VALIDATE else NONE
        assert spec.requirement == expected
        assert bool(spec.bn_sources) is (expected == BN_ANALYSIS)
    assert adapter.PLUGIN_ID == "jumptable-solver" and adapter.PACKAGE == plugins.KNOWN_PLUGINS["jumptable-solver"]


def test_manifest_fragment_lists_exactly_the_tools():
    path = os.path.join(os.path.dirname(adapter.__file__), "..", "manifest", "jumptable-solver.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    fragment = validate_fragment(json.loads(raw.decode("utf-8")), "jumptable-solver.json")
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in adapter.TOOLS}
    assert fragment["source"] == {"repo": "y637F9QQ2x/jumptable-solver", "ref": "1.0.1"}


def test_missing_plugin_still_lists_the_tools():
    plugins.configure(())
    registry = Registry(adapter.TOOLS, Config(include_timing=False))
    for spec in adapter.TOOLS:
        assert registry.get(spec.name) is not None
        assert code(registry.dispatch(spec.name, _min_args(spec.name))) == "plugin_unavailable", spec.name


# ---------------------------------------------------------------------------
# decode_table (none)
# ---------------------------------------------------------------------------


def test_decode_absolute_pointers(reg):
    targets = [0x401000, 0x401020, 0x401040]
    data = b"".join(pack(t, 8) for t in targets)
    result = reg.dispatch(DECODE, {"idiom": {"table": "0x402000", "count": 3, "entry_size": 8, "kind": "absolute"},
                                   "table_bytes": data.hex(), "arch": X64})
    item = ok(result)
    assert [c["target"] for c in item["cases"]["items"]] == ["0x401000", "0x401020", "0x401040"]
    assert [c["value"] for c in item["cases"]["items"]] == [0, 1, 2]
    assert [c["entry"] for c in item["cases"]["items"]] == [0, 1, 2]
    assert item["targets"] == ["0x401000", "0x401020", "0x401040"]
    assert item["problems"] == []
    assert item["idiom"]["kind"] == "absolute" and item["idiom"]["table"] == "0x402000"
    assert item["idiom"]["default"] is None and item["idiom"]["value_table"] is None
    labels = {row["target"]: row["label"] for row in item["case_labels"]}
    assert labels["0x401000"] == "case 0"


def test_decode_pic_offsets_with_default_and_shared_targets(reg):
    table = 0x402000
    targets = [0x401100, 0x401120, 0x401140, 0x401160, 0x401180, 0x401160, 0x4011A0, 0x4011C0]
    data = b"".join(pack(t - table, 4, signed=True) for t in targets)
    result = reg.dispatch(DECODE, {"idiom": {"table": hex(table), "count": 8, "entry_size": 4, "signed": True,
                                             "kind": "relative", "base_mode": "table", "default": "0x401400"},
                                   "table_bytes": data.hex(), "arch": X64})
    item = ok(result)
    assert item["cases"]["total"] == 9 and len(item["targets"]) == 8
    labels = {row["target"]: row["label"] for row in item["case_labels"]}
    assert labels["0x401160"] == "case 3, 5" and labels["0x401400"] == "default"
    assert item["idiom"]["default"] == "0x401400" and item["idiom"]["signed"] is True
    default_case = [c for c in item["cases"]["items"] if c["value"] is None]
    assert default_case == [{"value": None, "entry": -1, "target": "0x401400"}]


def test_decode_msvc_value_table(reg):
    image, table, values = 0x140000000, 0x140002000, 0x140002020
    targets = [0x140001100, 0x140001140, 0x140001180, 0x1400011C0]
    index = [0, 1, 1, 2, 3, 3, 3, 0, 2, 1]
    data = b"".join(pack(t - image, 4) for t in targets)
    result = reg.dispatch(DECODE, {"idiom": {"table": hex(table), "count": 4, "entry_size": 4, "kind": "relative",
                                             "base_mode": "explicit", "base": hex(image), "first_case": 1,
                                             "value_table": hex(values), "value_size": 1, "value_count": 10},
                                   "table_bytes": data.hex(), "value_table_bytes": bytes(index).hex(), "arch": X64})
    item = ok(result)
    assert [c["value"] for c in item["cases"]["items"]] == list(range(1, 11))
    labels = {row["target"]: row["label"] for row in item["case_labels"]}
    assert labels["0x140001100"] == "case 1, 8" and labels["0x1400011c0"] == "case 5 to 7"
    assert item["idiom"]["value_table"] == "0x140002020" and item["idiom"]["base"] == "0x140000000"


def test_decode_tbb_idiom_text(reg):
    source, table = 0x8100, 0x8104
    targets = [0x810A, 0x8110, 0x8120, 0x810A, 0x8130]
    data = b"".join(pack((t - table) >> 1, 1) for t in targets)
    result = reg.dispatch(DECODE, {"idiom_text": "tbb count=5", "source": hex(source),
                                   "table_bytes": data.hex(), "arch": THUMB})
    item = ok(result)
    assert item["idiom"]["table"] == "0x8104" and item["idiom"]["base_mode"] == "pc" and item["idiom"]["entry_size"] == 1
    assert [c["target"] for c in item["cases"]["items"]] == ["0x810a", "0x8110", "0x8120", "0x810a", "0x8130"]
    labels = {row["target"]: row["label"] for row in item["case_labels"]}
    assert labels["0x810a"] == "case 0, 3"


def test_decode_slot_idiom_needs_no_bytes(reg):
    result = reg.dispatch(DECODE, {"idiom": {"table": "0x8400", "count": 4, "kind": "slot", "stride": 4}, "arch": ARM})
    item = ok(result)
    assert item["targets"] == ["0x8400", "0x8404", "0x8408", "0x840c"]
    assert item["problems"] == [] and item["idiom"]["kind"] == "slot"
    # table_bytes is accepted but ignored for a slot idiom
    with_bytes = ok(reg.dispatch(DECODE, {"idiom": {"table": "0x8400", "count": 2, "kind": "slot", "stride": 4},
                                          "table_bytes": "0000", "arch": ARM}))
    assert with_bytes["targets"] == ["0x8400", "0x8404"]


def test_decode_reports_unreadable_entries(reg):
    table = 0x402000
    targets = [0x401100 + 0x20 * i for i in range(8)]
    data = (b"".join(pack(t - table, 4, signed=True) for t in targets))[:13]
    result = reg.dispatch(DECODE, {"idiom": {"table": hex(table), "count": 8, "entry_size": 4, "signed": True,
                                             "kind": "relative"}, "table_bytes": data.hex(), "arch": X64})
    item = ok(result)
    assert [p["entry"] for p in item["problems"]] == [3, 4, 5, 6, 7]
    assert item["problems"][0]["case"] == 3 and "could not be read" in item["problems"][0]["reason"]
    assert any("could not be decoded" in warning for warning in result["warnings"])


def test_decode_pages_cases(reg):
    targets = [0x401000 + 0x20 * i for i in range(5)]
    data = b"".join(pack(t, 8) for t in targets)
    result = reg.dispatch(DECODE, {"idiom": {"table": "0x402000", "count": 5, "entry_size": 8, "kind": "absolute"},
                                   "table_bytes": data.hex(), "arch": X64, "limit": 2})
    page = ok(result)["cases"]
    assert page["returned"] == 2 and page["next_offset"] == 2 and page["total"] == 5
    assert result["meta"]["truncated"] is True


def test_decode_requires_exactly_one_idiom_form(reg):
    assert code(reg.dispatch(DECODE, {"table_bytes": "00000000", "arch": X64})) == "invalid_input"
    both = reg.dispatch(DECODE, {"idiom": {"table": "0x1000", "count": 1}, "idiom_text": "table=0x1000 count=1",
                                 "arch": X64})
    assert code(both) == "invalid_input" and "exactly one" in both["error"]["message"]


def test_decode_absolute_needs_table_bytes(reg):
    result = reg.dispatch(DECODE, {"idiom": {"table": "0x1000", "count": 1, "entry_size": 4, "kind": "absolute"},
                                   "arch": X64})
    assert code(result) == "invalid_input" and "table_bytes is required" in result["error"]["message"]


def test_decode_value_table_needs_bytes(reg):
    result = reg.dispatch(DECODE, {"idiom": {"table": "0x2000", "count": 2, "entry_size": 4, "kind": "absolute",
                                             "value_table": "0x3000", "value_size": 1, "value_count": 2},
                                   "table_bytes": "0000000000000000", "arch": X64})
    assert code(result) == "invalid_input" and "value_table_bytes is required" in result["error"]["message"]


def test_decode_rejects_a_bad_idiom_field(reg):
    result = reg.dispatch(DECODE, {"idiom": {"table": "0x1000", "count": 4, "kind": "slot"}, "arch": ARM})
    assert code(result) == "invalid_input" and result["error"]["details"]["field"] == "stride"


def test_decode_pc_without_source_is_rejected(reg):
    result = reg.dispatch(DECODE, {"idiom": {"table": "0x8104", "count": 2, "entry_size": 1, "kind": "relative",
                                             "base_mode": "pc"}, "table_bytes": "0000", "arch": THUMB})
    assert code(result) == "invalid_input"


def test_decode_table_span_limit(reg):
    result = reg.dispatch(DECODE, {"idiom": {"table": "0x1000", "count": 2000, "entry_size": 4, "kind": "absolute",
                                             "stride": 4096}, "table_bytes": "", "arch": X64})
    assert code(result) == "limit_exceeded"


# ---------------------------------------------------------------------------
# parse_idiom (none)
# ---------------------------------------------------------------------------


def test_parse_idiom_roundtrips(reg):
    result = reg.dispatch(PARSE, {"idiom_text": "table=0x401000 count=32 size=4 signed kind=relative base=table "
                                  "shift=0 first=0", "arch": X64})
    item = ok(result)
    assert item["idiom"]["table"] == "0x401000" and item["idiom"]["count"] == 32
    assert item["idiom"]["signed"] is True and item["idiom"]["kind"] == "relative"
    again = ok(reg.dispatch(PARSE, {"idiom_text": item["canonical_text"], "arch": X64}))
    assert again["canonical_text"] == item["canonical_text"] and again["idiom"] == item["idiom"]


def test_parse_idiom_reports_the_bad_field(reg):
    result = reg.dispatch(PARSE, {"idiom_text": "table=0x1000 count=0", "arch": X64})
    assert code(result) == "invalid_input" and result["error"]["details"]["field"] == "count"


def test_parse_idiom_tbb_needs_source(reg):
    without = reg.dispatch(PARSE, {"idiom_text": "tbb count=5", "arch": THUMB})
    assert code(without) == "invalid_input" and without["error"]["details"]["field"] == "table"
    item = ok(reg.dispatch(PARSE, {"idiom_text": "tbb count=5", "source": "0x8100", "arch": THUMB}))
    assert item["idiom"]["table"] == "0x8104" and item["idiom"]["entry_size"] == 1 and item["idiom"]["base_mode"] == "pc"


# ---------------------------------------------------------------------------
# validate_targets (bn_analysis)
# ---------------------------------------------------------------------------

ABS_IDIOM = {"table": "0x402000", "count": 2, "entry_size": 8, "kind": "absolute"}


def _validate(reg, **arguments):
    arguments.setdefault("idiom", ABS_IDIOM)
    arguments.setdefault("arch", X64)
    return reg.dispatch(VALIDATE, arguments)


def test_validate_accepts_and_rejects(reg):
    analysis = {
        "segments": [{"start": "0x401000", "end": "0x402000", "executable": True},
                     {"start": "0x402000", "end": "0x403000"}],
        "code_facts": [{"target": "0x401000"}, {"target": "0x401020"}],
        "hull": ["0x401000", "0x401fff"],
    }
    result = _validate(reg, analysis=analysis, targets=["0x401000", "0x401020", "0x500000"], allow_partial=True)
    item = ok(result)
    by_target = {row["target"]: row for row in item["verdicts"]["items"]}
    assert by_target["0x401000"]["ok"] is True and by_target["0x401020"]["ok"] is True
    assert by_target["0x500000"]["ok"] is False and "not in any segment" in by_target["0x500000"]["reasons"]
    assert item["apply_targets"] == ["0x401000", "0x401020"] and item["blocked"] is None
    assert result["meta"]["analysis_source"] == "caller_supplied"


def test_validate_blocks_without_partial(reg):
    analysis = {"segments": [{"start": "0x401000", "end": "0x402000", "executable": True}],
                "code_facts": [{"target": "0x401000"}]}
    result = _validate(reg, analysis=analysis, targets=["0x401000", "0x500000"], allow_partial=False)
    item = ok(result)
    assert item["apply_targets"] == [] and item["blocked"] is not None and "failed validation" in item["blocked"]


def test_validate_hard_code_fact_rejects(reg):
    analysis = {"segments": [{"start": "0x401000", "end": "0x402000", "executable": True}],
                "code_facts": [{"target": "0x401000", "hard": "does not decode as an instruction"}]}
    result = _validate(reg, analysis=analysis, idiom={"table": "0x402000", "count": 1, "entry_size": 8,
                                                      "kind": "absolute"}, targets=["0x401000"])
    item = ok(result)
    verdict = item["verdicts"]["items"][0]
    assert verdict["ok"] is False and "does not decode as an instruction" in verdict["reasons"]
    assert item["blocked"] is not None


def test_validate_soft_fact_warns_then_rejects_with_strict(reg):
    analysis = {"segments": [{"start": "0x401000", "end": "0x402000", "executable": True}],
                "code_facts": [{"target": "0x401000", "soft": "inside a known instruction"}]}
    idiom = {"table": "0x402000", "count": 1, "entry_size": 8, "kind": "absolute"}
    lenient = ok(_validate(reg, analysis=analysis, idiom=idiom, targets=["0x401000"]))
    verdict = lenient["verdicts"]["items"][0]
    assert verdict["ok"] is True and "inside a known instruction" in verdict["warnings"]
    strict = ok(_validate(reg, analysis=analysis, idiom=idiom, targets=["0x401000"], strict_code=True))
    assert strict["verdicts"]["items"][0]["ok"] is False


def test_validate_rejects_other_function_start(reg):
    analysis = {"segments": [{"start": "0x401000", "end": "0x402000", "executable": True}],
                "other_function_starts": ["0x401020"],
                "code_facts": [{"target": "0x401000"}, {"target": "0x401020"}]}
    result = _validate(reg, analysis=analysis, targets=["0x401000", "0x401020"], allow_partial=True)
    item = ok(result)
    by_target = {row["target"]: row for row in item["verdicts"]["items"]}
    assert by_target["0x401020"]["ok"] is False and "the start of another function" in by_target["0x401020"]["reasons"]
    assert item["apply_targets"] == ["0x401000"]


def test_validate_warns_about_missing_code_facts(reg):
    analysis = {"segments": [{"start": "0x401000", "end": "0x402000", "executable": True}],
                "code_facts": [{"target": "0x401000"}]}
    result = _validate(reg, analysis=analysis, targets=["0x401000", "0x401020"], allow_partial=True)
    assert any("had no code_facts" in warning for warning in result["warnings"])


def test_validate_without_code_facts_warns(reg):
    analysis = {"segments": [{"start": "0x401000", "end": "0x402000", "executable": True}]}
    result = _validate(reg, analysis=analysis, idiom={"table": "0x402000", "count": 1, "entry_size": 8,
                                                      "kind": "absolute"}, targets=["0x401000"])
    item = ok(result)
    assert item["apply_targets"] == ["0x401000"] and item["blocked"] is None
    assert any("no code_facts were supplied" in warning for warning in result["warnings"])


def test_validate_pages_verdicts(reg):
    analysis = {"segments": [{"start": "0x401000", "end": "0x402000", "executable": True}]}
    result = _validate(reg, analysis=analysis, idiom={"table": "0x402000", "count": 3, "entry_size": 8,
                                                      "kind": "absolute"},
                       targets=["0x401000", "0x401020", "0x401040"], limit=1)
    page = ok(result)["verdicts"]
    assert page["returned"] == 1 and page["total"] == 3 and page["next_offset"] == 1
    assert result["meta"]["truncated"] is True


def test_validate_rejects_bad_idiom(reg):
    result = _validate(reg, analysis={"segments": []}, idiom={"table": "0x1000", "count": 4, "kind": "slot"},
                       targets=["0x1000"], arch=ARM)
    assert code(result) == "invalid_input" and result["error"]["details"]["field"] == "stride"


def test_validate_rejects_backwards_hull(reg):
    analysis = {"segments": [{"start": "0x401000", "end": "0x402000", "executable": True}],
                "hull": ["0x402000", "0x401000"]}
    result = _validate(reg, analysis=analysis, targets=["0x401000"])
    assert code(result) == "invalid_input" and "low <= high" in result["error"]["message"]


def test_validate_finds_an_odd_keyed_thumb_code_fact(reg):
    # An interworking (ARM) target with bit 0 set is Thumb code; the core checks the even code address, so a
    # code_fact the caller keyed on the odd target is found by the thumb fallback (facts.get(address | 1)).
    analysis = {"segments": [{"start": "0x401000", "end": "0x402000", "executable": True}],
                "code_facts": [{"target": "0x401001"}]}
    result = _validate(reg, analysis=analysis,
                       idiom={"table": "0x402000", "count": 1, "entry_size": 4, "kind": "absolute"},
                       targets=["0x401001"], arch=ARM)
    item = ok(result)
    verdict = item["verdicts"]["items"][0]
    assert verdict["target"] == "0x401001" and verdict["ok"] is True
    assert item["apply_targets"] == ["0x401001"] and item["blocked"] is None
    # the odd-keyed fact was used, so nothing is reported as unchecked for want of code_facts
    assert not any("had no code_facts" in warning for warning in result["warnings"])


def test_validate_core_cancellation_is_reported(reg, monkeypatch):
    errors = plugins.import_core("jumptable-solver", "jumptable_solver", "errors")

    def make(real):
        def validate(*args, **kwargs):
            raise errors.AnalysisCancelled("cancelled while checking the targets")
        return SimpleNamespace(validate=validate, decide=real.decide)

    stand_in(monkeypatch, "validate", make)
    result = _validate(reg, analysis={"segments": [{"start": "0x401000", "end": "0x402000", "executable": True}]},
                       targets=["0x401000"])
    assert code(result) == "internal_error"


# ---------------------------------------------------------------------------
# decode_table: first-case formats, defensive core branches and ignored bytes
# ---------------------------------------------------------------------------


def test_decode_first_case_string_and_large_values(reg):
    targets = [0x401000, 0x401020, 0x401040]
    data = b"".join(pack(t, 8) for t in targets)
    # a negative first case supplied as a decimal string: the case values count up from it
    negative = ok(reg.dispatch(DECODE, {"idiom": {"table": "0x402000", "count": 3, "entry_size": 8,
                                                  "kind": "absolute", "first_case": "-5"},
                                         "table_bytes": data.hex(), "arch": X64}))
    assert [c["value"] for c in negative["cases"]["items"]] == [-5, -4, -3]
    assert negative["idiom"]["first_case"] == -5
    # a first case near the top of the signed 64-bit range, as a 0x string: it is echoed and returned as a
    # decimal string because it does not fit a JSON-safe integer
    big = (1 << 63) - 3
    large = ok(reg.dispatch(DECODE, {"idiom": {"table": "0x402000", "count": 1, "entry_size": 8,
                                              "kind": "absolute", "first_case": hex(big)},
                                     "table_bytes": pack(0x401000, 8).hex(), "arch": X64}))
    assert large["cases"]["items"][0]["value"] == str(big)
    assert large["idiom"]["first_case"] == str(big)


def test_decode_ignores_value_bytes_without_a_value_table(reg):
    result = reg.dispatch(DECODE, {"idiom": {"table": "0x402000", "count": 1, "entry_size": 8, "kind": "absolute"},
                                   "table_bytes": pack(0x401000, 8).hex(), "value_table_bytes": "00", "arch": X64})
    item = ok(result)
    assert item["targets"] == ["0x401000"]
    assert any("value_table_bytes was ignored" in warning for warning in result["warnings"])


def test_decode_core_cancellation_is_reported(reg, monkeypatch):
    errors = plugins.import_core("jumptable-solver", "jumptable_solver", "errors")

    def make(real):
        def evaluate(*args, **kwargs):
            raise errors.AnalysisCancelled("cancelled while decoding the table")
        return SimpleNamespace(evaluate=evaluate, case_labels=real.case_labels)

    stand_in(monkeypatch, "evaluate", make)
    result = reg.dispatch(DECODE, {"idiom": {"table": "0x402000", "count": 1, "entry_size": 8, "kind": "absolute"},
                                   "table_bytes": pack(0x401000, 8).hex(), "arch": X64})
    assert code(result) == "internal_error"


def test_decode_core_limit_is_reported(reg, monkeypatch):
    errors = plugins.import_core("jumptable-solver", "jumptable_solver", "errors")

    def make(real):
        def evaluate(*args, **kwargs):
            raise errors.LimitError("the decoded table is impossibly large", field="count")
        return SimpleNamespace(evaluate=evaluate, case_labels=real.case_labels)

    stand_in(monkeypatch, "evaluate", make)
    result = reg.dispatch(DECODE, {"idiom": {"table": "0x402000", "count": 1, "entry_size": 8, "kind": "absolute"},
                                   "table_bytes": pack(0x401000, 8).hex(), "arch": X64})
    assert code(result) == "limit_exceeded" and result["error"]["details"]["field"] == "count"


# ---------------------------------------------------------------------------
# parse_idiom: no architecture, and a limit error that names no field
# ---------------------------------------------------------------------------


def test_parse_idiom_without_arch(reg):
    item = ok(reg.dispatch(PARSE, {"idiom_text": "table=0x1000 count=4 size=4 kind=absolute"}))
    assert item["idiom"]["table"] == "0x1000" and item["idiom"]["count"] == 4
    assert item["idiom"]["kind"] == "absolute"


def test_parse_idiom_too_many_words_is_a_limit(reg):
    result = reg.dispatch(PARSE, {"idiom_text": " ".join(["x"] * 33), "arch": X64})
    assert code(result) == "limit_exceeded" and "words" in result["error"]["message"]


# ---------------------------------------------------------------------------
# adapter helpers: the signed-case parser's own validation
# ---------------------------------------------------------------------------


def test_parse_signed_accepts_and_rejects_values():
    assert adapter._parse_signed(5, "idiom.first_case") == 5
    assert adapter._parse_signed("-0x10", "idiom.first_case") == -16
    assert adapter._parse_signed("42", "idiom.first_case") == 42
    with pytest.raises(InputError):
        adapter._parse_signed(True, "idiom.first_case")           # a boolean is not a signed integer
    with pytest.raises(InputError):
        adapter._parse_signed(1.5, "idiom.first_case")            # a float is neither an int nor a string
    with pytest.raises(InputError):
        adapter._parse_signed("not a number", "idiom.first_case")  # not a decimal or 0x hex string
    with pytest.raises(InputError):
        adapter._parse_signed(str(1 << 63), "idiom.first_case")    # beyond the signed 64-bit range


def test_case_value_output_form():
    assert adapter._case_value(None) is None
    assert adapter._case_value(7) == 7
    big = 1 << 60
    assert adapter._case_value(big) == str(big)
