"""xref-inspector adapter tests (need an xref-inspector checkout: see the plugin_registry fixture).

Every tool is bn_analysis, so all inputs are Binary Ninja-shaped data built here: IL expression trees as
pre-order node lists (operation name, operands by role, integer operands, address, size, data-flow value).
One set is transcribed from Binary Ninja's MLIL/LLIL of a real function (see REAL_SITES).  The only test
that touches a system binary is gated behind BN_ORCH_REAL_BINARIES and carries no coverage.
"""

from __future__ import annotations

import json
import os
import time

import pytest
from realbin import requires_real_binaries, system_binaries  # tests/realbin.py (tests/ is on sys.path)

from bn_orchestrator import plugins
from bn_orchestrator.adapters import xref_inspector
from bn_orchestrator.adapters.base import BN_ANALYSIS, StrictValidator, ToolSpec

XREFS = "xref-inspector.classify_xrefs"
FIELDS = "xref-inspector.classify_field_xrefs"
PATHS = "xref-inspector.classify_paths"
TOOLS = (XREFS, FIELDS, PATHS)
MANIFEST = os.path.join(os.path.dirname(xref_inspector.__file__), os.pardir, "manifest", "xref-inspector.json")

TARGET = 0x404000  # a 16-byte data variable: struct { int count; int flags; void *handler; }
LAYOUT = {
    "base": "0x404000",
    "width": 16,
    "members": [
        {"name": "count", "offset": 0, "width": 4},
        {"name": "flags", "offset": 4, "width": 4},
        {"name": "handler", "offset": 8, "width": 8},
    ],
}


# ----------------------------------------------------------------- builders


def const(value, op="MLIL_CONST_PTR", **extra):
    node = {"op": op, "ints": [{"name": "constant", "value": value}]}
    node.update(extra)
    return node


def node(op, *operands, **extra):
    """A node whose operands are (role, child index) pairs."""
    built = {"op": op}
    if operands:
        built["operands"] = [{"role": role, "node": child} for role, child in operands]
    built.update(extra)
    return built


def instr(level, text, *nodes):
    return {"il_level": level, "text": text, "nodes": list(nodes)}


def site(address, function, *instructions, disassembly=None):
    built = {"address": address, "instructions": list(instructions)}
    if function is not None:
        built["function"] = function
    if disassembly is not None:
        built["disassembly"] = disassembly
    return built


def load_site():
    """eax = [0x404000].d -- a 4-byte read of count."""
    return site(
        "0x401000",
        "0x400f00",
        instr(
            "MLIL",
            "eax = [0x404000].d",
            node("MLIL_SET_VAR", ("src", 1)),
            node("MLIL_LOAD", ("src", 2), size=4),
            const("0x404000"),
        ),
    )


def store_site():
    """[0x404004].d = 1 -- a 4-byte write of flags."""
    return site(
        "0x401010",
        "0x400f00",
        instr(
            "MLIL",
            "[0x404004].d = 1",
            node("MLIL_STORE", ("dest", 1), ("src", 2), size=4),
            const(0x404004),
            const(1, "MLIL_CONST"),
        ),
    )


def call_site():
    """sub_401500(&data_404000) -- the address passed as a call parameter."""
    return site(
        "0x401020",
        "0x401500",
        instr(
            "MLIL",
            "sub_402000(0x404000)",
            node("MLIL_CALL", ("dest", 1), ("params", 2)),
            const("0x402000"),
            const("0x404000"),
        ),
    )


def llil_only_site():
    """MLIL shows nothing in range; the LLIL at the site holds the constant (rcx = 0x404008)."""
    return site(
        "0x401030",
        "0x401500",
        instr("MLIL", "rcx = arg1", node("MLIL_SET_VAR", ("src", 1)), node("MLIL_VAR")),
        instr("LLIL", "rcx = 0x404008", node("LLIL_SET_REG", ("src", 1)), const("0x404008", "LLIL_CONST_PTR")),
    )


def data_flow_site():
    """adrp/add: the register's data-flow value lands in the target, then it is loaded (8 bytes, handler)."""
    return site(
        "0x401040",
        "0x401500",
        instr(
            "MLIL",
            "x0 = [x8].q",
            node("MLIL_SET_VAR", ("src", 1)),
            node("MLIL_LOAD", ("src", 2), size=8),
            node("MLIL_VAR", value="0x404008"),
        ),
    )


def unresolved_site():
    return site(
        "0x401050",
        "0x401500",
        instr("MLIL", "return 0", node("MLIL_RET", ("src", 1)), const(0, "MLIL_CONST")),
        disassembly="jmp qword [rel data_404008]",
    )


def analysis(*sites, **extra):
    built = {"sites": list(sites), "functions": [{"address": "0x400f00", "name": "main"},
                                                  {"address": "0x401500", "name": "worker"}]}
    built.update(extra)
    return built


def classify(plugin_registry, sites=None, **arguments):
    arguments.setdefault("analysis", analysis(*(sites if sites is not None else default_sites())))
    arguments.setdefault("start", hex(TARGET))
    arguments.setdefault("end", hex(TARGET + 16))
    if arguments["end"] is None:  # end=None: leave end out (a single address)
        del arguments["end"]
    return plugin_registry("xref-inspector").dispatch(XREFS, arguments)


def default_sites():
    return [load_site(), store_site(), call_site(), llil_only_site(), data_flow_site(), unresolved_site()]


def rows(result):
    return result["data"]["rows"]["items"]


def by_address(result):
    return {row["address"]: row for row in rows(result)}


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


# ----------------------------------------------------------------- classify_xrefs: happy path


def test_classify_xrefs_follows_the_plugin_tiers(plugin_registry):
    result = classify(plugin_registry, analysis=analysis(*default_sites(), layout=LAYOUT))
    data = ok(result)
    found = by_address(result)
    assert found["0x401000"] == {
        "address": "0x401000", "function": "0x400f00", "function_name": "main", "access": "read",
        "text": "eax = [0x404000].d", "offset": 0, "size": 4, "field": "count", "il_level": "mlil",
    }
    assert found["0x401010"]["access"] == "write" and found["0x401010"]["field"] == "flags"
    assert found["0x401010"]["offset"] == 4 and found["0x401010"]["size"] == 4
    assert found["0x401020"]["access"] == "addr_taken" and found["0x401020"]["size"] is None
    assert found["0x401030"]["il_level"] == "llil" and found["0x401030"]["field"] == "handler"
    assert (found["0x401040"]["access"], found["0x401040"]["il_level"], found["0x401040"]["size"]) == (
        "read", "mlil_data_flow", 8)
    unknown = found["0x401050"]
    assert unknown["access"] == "unknown" and unknown["il_level"] == "disassembly"
    assert unknown["text"] == "jmp qword [rel data_404008]" and unknown["offset"] is None
    assert data["summary"] == {"total": 6, "counts": {"read": 2, "write": 1, "addr_taken": 2, "call": 0, "unknown": 1}}
    assert data["sites"] == {"code": 6, "data": 0, "unresolved": 1, "data_flow": 1, "pruned": 0, "duplicates": 0}
    assert data["target"] == {"kind": "address", "name": "0x404000", "start": "0x404000", "last": "0x40400f",
                              "length": 16}
    assert data["complete"] is True and data["filter"] == []
    worker = next(item for item in data["functions"]["items"] if item["name"] == "worker")
    assert worker["total"] == 4 and worker["strongest"] == "read"
    assert {item["field"] for item in data["fields"]["items"]} == {"count", "flags", "handler"}
    assert any("held no IL expression matching" in warning for warning in result["warnings"])
    assert result["meta"]["analysis_source"] == "caller_supplied" and result["meta"]["bytes_read"] == 0


def test_calls_jumps_and_intrinsics(plugin_registry):
    target = 0x402000
    sites = [
        site("0x401100", "0x401100",
             instr("MLIL", "sub_402000()", node("MLIL_CALL", ("dest", 1)), const(target))),
        site("0x401110", "0x401100",
             instr("LLIL", "jump(0x402000)", node("LLIL_JUMP", ("dest", 1)), const(target, "LLIL_CONST_PTR"))),
        site("0x401120", "0x401100",
             instr("MLIL", "__builtin_memcpy(0x402000, rsi, 0x10)",
                   node("MLIL_INTRINSIC", ("params", 1), ("params", 2), label="__builtin_memcpy"),
                   const(target), node("MLIL_VAR"))),
        site("0x401130", "0x401100",
             instr("MLIL", "_InterlockedIncrement(0x402000)",
                   node("MLIL_INTRINSIC", ("params", 1), label="_InterlockedIncrement"), const(target))),
    ]
    result = classify(plugin_registry, sites, start=hex(target), end=None, target_name="sub_402000")
    found = [(row["address"], row["access"]) for row in rows(result)]
    assert found == [("0x401100", "call"), ("0x401110", "call"), ("0x401120", "write"),
                     ("0x401130", "read"), ("0x401130", "write")]
    assert result["data"]["target"]["name"] == "sub_402000" and result["data"]["target"]["length"] == 1


def test_real_binary_ninja_il(plugin_registry):
    """IL transcribed from Binary Ninja (dfshim.dll, CSmartPtr<CComObject<CWindowClassSection>>::Allocate).

    MLIL 0x18005c315: [rax_1].q = 0x18012d6d8 (the vftable constant comes from the lea at 0x18005c2fe);
    LLIL 0x18005c2fe: rcx = 0x18012d6d8; MLIL 0x18005c2ea: rax_1 = 0x180006aeb(rcx, HEAP_NONE, 0x40).
    """
    store = instr(
        "MLIL", "[rax_1].q = 0x18012d6d8",
        node("MLIL_STORE", ("dest", 1), ("src", 2), size=8, address="0x18005c315"),
        node("MLIL_VAR", size=8),
        const("0x18012d6d8", size=8),
    )
    lea = instr("LLIL", "rcx = 0x18012d6d8",
                node("LLIL_SET_REG", ("src", 1), address="0x18005c2fe"),
                const("0x18012d6d8", "LLIL_CONST_PTR", address="0x18005c2fe"))
    call = instr(
        "MLIL", "rax_1 = 0x180006aeb(rcx, HEAP_NONE, 0x40)",
        node("MLIL_CALL", ("dest", 1), ("params", 2), ("params", 3), ("params", 4), address="0x18005c2ea"),
        const("0x180006aeb"), node("MLIL_VAR"), const(0, "MLIL_CONST"), const(0x40, "MLIL_CONST"),
    )
    function = "0x18005c2b8"
    vtable = {"sites": [site("0x18005c2fe", function, store, lea), site("0x18005c315", function, store)],
              "address_bits": 64}
    result = classify(plugin_registry, analysis=vtable, start="0x18012d6d8", end=None)
    found = by_address(result)
    # The lea's own MLIL is the store it was folded into; the constant there has no recorded origin, so the
    # store is searched for the lea's site too: both sites take the address (store source), at offset 0.
    assert {address: row["access"] for address, row in found.items()} == {"0x18005c2fe": "addr_taken",
                                                                          "0x18005c315": "addr_taken"}
    assert all(row["il_level"] == "mlil" and row["offset"] == 0 for row in found.values())
    heap = plugin_registry("xref-inspector").dispatch(
        XREFS, {"analysis": {"sites": [site("0x18005c2ea", function, call)]}, "start": "0x180006aeb"})
    assert [(row["access"], row["text"]) for row in rows(heap)] == [("call", "rax_1 = 0x180006aeb(rcx, HEAP_NONE, 0x40)")]


def test_site_attribution_drops_expressions_of_other_instructions(plugin_registry):
    other = site("0x401060", None, instr(
        "MLIL", "[0x404000].d = eax",
        node("MLIL_STORE", ("dest", 1), ("src", 2), size=4),
        const("0x404000", address="0x401064"),  # generated from another instruction
        node("MLIL_VAR"),
    ), disassembly="mov dword [rel 0x404000], eax")
    row = rows(classify(plugin_registry, [other]))[0]
    assert row["access"] == "unknown" and row["function"] is None and row["function_name"] is None


def test_data_flow_can_be_disabled(plugin_registry):
    result = classify(plugin_registry, [data_flow_site()], data_flow=False)
    assert rows(result)[0]["access"] == "unknown" and result["data"]["sites"]["data_flow"] == 0


def test_data_flow_value_is_ignored_on_non_value_expressions(plugin_registry):
    # A value on a call (not a value-source expression) is not read, as in bn_adapter.describe_il_values.
    call = site("0x401070", "0x401500", instr("MLIL", "call()", node("MLIL_CALL", value="0x404000")))
    assert rows(classify(plugin_registry, [call]))[0]["access"] == "unknown"


def test_negative_constants_follow_the_address_width(plugin_registry):
    sites = [site("0x1000", "0x1000", instr("MLIL", "eax = [0xffff8000].d",
                                           node("MLIL_SET_VAR", ("src", 1)), node("MLIL_LOAD", ("src", 2), size=4),
                                           const(-0x8000)))]
    narrow = classify(plugin_registry, sites, analysis={"sites": sites, "address_bits": 32},
                      start="0xffff8000", end="0xffff8004")
    assert rows(narrow)[0]["access"] == "read"
    wide = classify(plugin_registry, sites, analysis={"sites": sites}, start="0xffff8000", end="0xffff8004")
    assert rows(wide)[0]["access"] == "unknown"  # 64-bit: -0x8000 is 0xffffffffffff8000


def test_data_refs(plugin_registry):
    refs = [
        {"address": "0x405000", "value": "0x404008", "text": "pointer in data: g_table"},
        {"address": "0x405008", "value": "0x500000"},
        {"address": "0x405010"},
        {"address": "0x405000"},
    ]
    result = classify(plugin_registry, [], analysis={"sites": [], "data_refs": refs, "layout": LAYOUT})
    data = ok(result)
    assert data["sites"]["data"] == 3 and data["sites"]["duplicates"] == 1
    first, second, third = rows(result)
    assert first["text"] == "pointer in data: g_table" and first["offset"] == 8 and first["field"] == "handler"
    assert second["offset"] is None and second["field"] is None and third["text"] == "pointer in data"
    assert {row["il_level"] for row in rows(result)} == {"data"} and data["summary"]["counts"]["addr_taken"] == 3


def test_array_layout_names_elements(plugin_registry):
    layout = {"base": "0x404000", "width": 16, "element_width": 4, "count": 4}
    result = classify(plugin_registry, [store_site()], analysis={"sites": [store_site()], "layout": layout})
    assert rows(result)[0]["field"] == "[1]"


def test_layout_without_structure_only_warns(plugin_registry):
    result = classify(plugin_registry, analysis={"sites": [load_site()], "layout": {"base": "0x404000", "width": 16}})
    assert rows(result)[0]["field"] is None
    assert any("fields are not named" in warning for warning in result["warnings"])


def test_duplicate_sites_are_classified_once(plugin_registry):
    result = classify(plugin_registry, [load_site(), load_site()])
    assert result["data"]["sites"]["code"] == 1 and result["data"]["sites"]["duplicates"] == 1
    assert any("more than once" in warning for warning in result["warnings"])


# ----------------------------------------------------------------- filters, sorting, paging


def test_filters_and_sorting(plugin_registry):
    registry_call = lambda **kw: classify(plugin_registry, analysis=analysis(*default_sites(), layout=LAYOUT), **kw)
    reads = registry_call(access_kinds=["read", "write"])
    assert {row["access"] for row in rows(reads)} == {"read", "write"}
    assert reads["data"]["summary"]["total"] == 6 and reads["data"]["shown"]["total"] == 3
    assert reads["data"]["filter"] == ["Access kinds shown: READ, WRITE"]
    mains = registry_call(function_filter="main, 0x401500, nosuch")
    assert len(rows(mains)) == 6 and any("nosuch" in warning for warning in mains["warnings"])
    only_main = registry_call(function_filter="main")
    assert {row["function_name"] for row in rows(only_main)} == {"main"}
    assert only_main["data"]["filter"] == ["Functions: main"]
    fields = registry_call(offsets="flags, 8-15")
    assert {row["field"] for row in rows(fields)} == {"flags", "handler"}
    text = registry_call(text="0X404000")
    assert [row["address"] for row in rows(text)] == ["0x401000", "0x401020"]
    unresolved = registry_call(unresolved_only=True)
    assert [row["address"] for row in rows(unresolved)] == ["0x401050"]
    by_access = registry_call(sort="access")
    assert [row["access"] for row in rows(by_access)][:2] == ["read", "read"]
    descending = registry_call(sort="function", descending=True)
    assert rows(descending)[-1]["function_name"] == "main"


def test_rows_are_paginated(plugin_registry):
    result = classify(plugin_registry, limit=2, offset=1)
    page = result["data"]["rows"]
    assert page["returned"] == 2 and page["offset"] == 1 and page["next_offset"] == 3 and page["total"] == 6
    assert result["meta"]["truncated"] is True and result["data"]["complete"] is True


def test_summaries_are_capped(plugin_registry, monkeypatch):
    monkeypatch.setattr(xref_inspector, "MAX_SUMMARY_ROWS", 1)
    result = classify(plugin_registry, analysis=analysis(*default_sites(), layout=LAYOUT))
    assert len(result["data"]["functions"]["items"]) == 1 and result["data"]["functions"]["total"] == 2
    assert len(result["data"]["fields"]["items"]) == 1 and result["meta"]["truncated"] is True
    assert any("summary lists the 1" in warning for warning in result["warnings"])


def test_bad_filters_are_input_errors(plugin_registry):
    for arguments, needle in (
        ({"function_filter": "f(oo"}, "function_filter is malformed"),
        ({"offsets": "0x10-0x2"}, "offsets is malformed"),
        ({"text": "a\x01b"}, "control characters"),
        ({"access_kinds": ["sideways"]}, "$.access_kinds[0]"),
        ({"sort": "colour"}, "$.sort"),
    ):
        result = classify(plugin_registry, **arguments)
        assert result["error"]["code"] == "invalid_input", arguments
        assert needle in result["error"]["message"], result["error"]["message"]


# ----------------------------------------------------------------- empty, truncated, garbage input


def test_empty_input_is_an_honest_empty_answer(plugin_registry):
    result = classify(plugin_registry, [], analysis={"sites": []})
    data = ok(result)
    assert data["summary"]["total"] == 0 and data["rows"]["items"] == [] and data["functions"]["items"] == []
    assert any("nothing was classified" in warning for warning in result["warnings"])


def test_truncated_node_list_is_rejected_with_its_path(plugin_registry):
    cut = site("0x401000", "0x400f00", instr("MLIL", "eax = [0x404000].d",
                                             node("MLIL_SET_VAR", ("src", 1)), node("MLIL_LOAD", ("src", 2))))
    result = classify(plugin_registry, [cut])
    assert result["error"]["code"] == "invalid_input"
    assert "$.analysis.sites[0].instructions[0].nodes[1].operands[0].node is 2" in result["error"]["message"]
    assert "truncated" in result["error"]["message"]
    backwards = site("0x401000", None, instr("MLIL", "x", node("MLIL_SET_VAR", ("src", 1)), node("MLIL_ADD", ("left", 1))))
    assert classify(plugin_registry, [backwards])["error"]["code"] == "invalid_input"


def test_pruned_trees_are_reported(plugin_registry):
    deep = [node("MLIL_ADD", ("left", index + 1)) for index in range(80)] + [const("0x404000")]
    result = classify(plugin_registry, [site("0x401000", None, instr("MLIL", "deep", *deep), disassembly="x")])
    data = ok(result)
    assert data["sites"]["pruned"] == 1 and data["complete"] is False and result["meta"]["truncated"] is True
    assert any("not searched completely" in warning for warning in result["warnings"])


def test_garbage_operations_are_conservatively_unknown(plugin_registry):
    garbage = site("0x401000", None, instr(
        "MLIL", "\x00garbage\u202e",
        node("%%%", ("???", 1)), node("NOT_AN_OP", ("src", 2), label="x" * 256),
        const("0x404000", "lowercase_and_wrong"),
    ), disassembly="\x07bell")
    row = rows(classify(plugin_registry, [garbage]))[0]
    assert row["access"] == "unknown" and row["il_level"] == "disassembly" and row["text"] == "\ufffdbell"


def test_wrongly_shaped_analysis_is_rejected_by_the_schema(plugin_registry):
    registry = plugin_registry("xref-inspector")
    cases = [
        ({"analysis": "not an object", "start": "0x1"}, "$.analysis"),
        ({"analysis": {"sites": [{"address": "0x1"}]}, "start": "0x1"}, "$.analysis.sites[0]"),
        ({"analysis": {"sites": [site("0x1", None, instr("XLIL", "t", node("MLIL_RET")))]}, "start": "0x1"},
         "$.analysis.sites[0].instructions[0].il_level"),
        ({"analysis": {"sites": [], "smuggled": 1}, "start": "0x1"}, "$.analysis"),
        ({"analysis": {"sites": []}, "start": "0x1", "path": "C:/x.exe"}, "$"),
        ({"analysis": {"sites": [site("0x1", None, instr("MLIL", "t", const("0xZZ")))]}, "start": "0x1"},
         "$.analysis.sites[0].instructions[0].nodes[0].ints[0].value"),
    ]
    for arguments, location in cases:
        result = registry.dispatch(XREFS, arguments)
        assert result["error"]["code"] == "invalid_input", arguments
        assert location in result["error"]["message"], result["error"]["message"]


def test_out_of_range_integers_are_input_errors(plugin_registry):
    for value in ("-0xffffffffffffffff", "99999999999999999999"):
        bad = site("0x1", None, instr("MLIL", "t", const(value)))
        result = classify(plugin_registry, [bad])
        assert result["error"]["code"] == "invalid_input" and "does not fit in 64 bits" in result["error"]["message"]
    flow = site("0x1", None, instr("MLIL", "t", node("MLIL_VAR", value="-0x8000000000000001")))
    assert "nodes[0].value" in classify(plugin_registry, [flow])["error"]["message"]


def test_bad_targets_and_layouts(plugin_registry):
    assert "end must be greater than start" in classify(plugin_registry, start="0x10", end="0x10")["error"]["message"]
    huge = classify(plugin_registry, start="0x0", end=hex((1 << 32) + 1))
    assert "longer than" in huge["error"]["message"]
    both = dict(LAYOUT, element_width=4, count=4)
    assert "not both" in classify(plugin_registry, analysis={"sites": [], "layout": both})["error"]["message"]
    no_count = {"base": "0x404000", "width": 16, "element_width": 4}
    assert "needs count" in classify(plugin_registry, analysis={"sites": [], "layout": no_count})["error"]["message"]


def test_shared_sub_expressions_are_rejected(plugin_registry):
    # A DAG would be expanded once per use: 64 nodes listing each child twice stand for a 2**64-node tree.
    dag = [node("MLIL_ADD", ("left", index + 1), ("right", index + 1)) for index in range(63)] + [const("0x404000")]
    result = classify(plugin_registry, [site("0x401000", None, instr("MLIL", "dag", *dag))])
    assert result["error"]["code"] == "invalid_input"
    assert "nodes[0].operands[1].node is 1, which is already an operand of node 0" in result["error"]["message"]
    assert result["error"]["details"] == {"path": "$.analysis.sites[0].instructions[0].nodes[0].operands[1].node"}


def test_paging_offsets_stay_json_safe(plugin_registry):
    for name, arguments in ((XREFS, {"analysis": {"sites": []}, "start": "0x1"}),
                            (FIELDS, {"analysis": {"sites": []}, "type_name": "T", "field_offset": 0}),
                            (PATHS, {"analysis": {"references": []}})):
        result = plugin_registry("xref-inspector").dispatch(name, dict(arguments, offset=10 ** 30))
        assert result["error"]["code"] == "invalid_input" and "$.offset" in result["error"]["message"]
    beyond = classify(plugin_registry, offset=(1 << 53) - 1)
    assert beyond["data"]["rows"]["items"] == [] and beyond["data"]["rows"]["total"] == 6


def test_blank_filters_and_names_mean_the_defaults(plugin_registry):
    for blank in ("", "   "):
        result = classify(plugin_registry, function_filter=blank, offsets=blank)
        assert result["data"]["shown"]["total"] == 6 and result["data"]["filter"] == []
    named = classify(plugin_registry, target_name="\t \n ")  # cleans to nothing
    assert named["data"]["target"]["name"] == "0x404000"


def test_the_node_budget_is_enforced(plugin_registry, monkeypatch):
    monkeypatch.setattr(xref_inspector, "MAX_TOTAL_NODES", 5)
    result = classify(plugin_registry)
    assert result["error"]["code"] == "limit_exceeded" and result["error"]["details"] == {"max_total_nodes": 5}


def test_end_of_address_space(plugin_registry):
    top = (1 << 64) - 1
    sites = [site(hex(top - 4), None, instr("MLIL", "t", node("MLIL_SET_VAR", ("src", 1)),
                                            node("MLIL_LOAD", ("src", 2), size=1), const(-1)))]
    result = classify(plugin_registry, sites, analysis={"sites": sites}, start=hex(top), end=None)
    assert result["data"]["target"]["last"] == hex(top) and rows(result)[0]["access"] == "read"


# ----------------------------------------------------------------- classify_field_xrefs


def field_site(address, root_op="HLIL_ASSIGN", role="dest", offset=4, level="HLIL", **extra):
    """p->flags = 1 (role dest) or x = p->flags (role src)."""
    deref = node("HLIL_DEREF_FIELD", ("src", 2), ints=[{"name": "offset", "value": offset}], size=4)
    other = const(1, "HLIL_CONST")
    if role == "dest":
        nodes = [node(root_op, ("dest", 1), ("src", 3)), deref, node("HLIL_VAR"), other]
    else:
        nodes = [node(root_op, ("dest", 3), ("src", 1)), deref, node("HLIL_VAR"), node("HLIL_VAR")]
    return site(address, "0x400f00", instr(level, f"field at {address}", *nodes), **extra)


def fields(plugin_registry, sites, **arguments):
    arguments.setdefault("analysis", {"sites": sites, "functions": [{"address": "0x400f00", "name": "main"}]})
    arguments.setdefault("type_name", "Config")
    arguments.setdefault("member", "flags")
    arguments.setdefault("field_offset", 4)
    return plugin_registry("xref-inspector").dispatch(FIELDS, arguments)


def test_classify_field_xrefs(plugin_registry):
    mlil_store = site("0x401030", "0x400f00", instr(
        "MLIL", "[rax + 4].d = 0",
        node("MLIL_STORE_STRUCT", ("dest", 1), ("src", 2), ints=[{"name": "offset", "value": 4}], size=4),
        node("MLIL_VAR"), const(0, "MLIL_CONST")))
    sites = [
        field_site("0x401000"),
        field_site("0x401010", role="src"),
        field_site("0x401020", offset=8, disassembly="mov eax, [rcx+8]"),
        mlil_store,
    ]
    result = fields(plugin_registry, sites, width=4)
    data = ok(result)
    found = {row["address"]: row for row in rows(result)}
    assert found["0x401000"]["access"] == "write" and found["0x401000"]["il_level"] == "hlil"
    assert found["0x401010"]["access"] == "read" and found["0x401010"]["size"] == 4
    assert found["0x401020"]["access"] == "unknown" and found["0x401020"]["text"] == "mov eax, [rcx+8]"
    assert found["0x401030"] == {**found["0x401030"], "access": "write", "il_level": "mlil", "field": "flags"}
    assert all(row["offset"] == 0 for row in rows(result))
    assert data["target"] == {"kind": "type_field", "name": "Config.flags", "start": None, "last": None, "length": 4,
                              "type_name": "Config", "member": "flags", "field_offset": 4}
    assert data["sites"]["unresolved"] == 1 and data["fields"]["items"][0]["field"] == "flags"


def test_field_member_is_optional_and_the_recorded_size_is_used(plugin_registry):
    # bn_adapter.collect_type_field_xrefs: the IL access width, else TypeFieldReference.size.
    unsized = site("0x401000", "0x400f00", instr(
        "HLIL", "rcx->timeout = 1",
        node("HLIL_ASSIGN", ("dest", 1), ("src", 3)),
        node("HLIL_DEREF_FIELD", ("src", 2), ints=[{"name": "offset", "value": 4}]),
        node("HLIL_VAR"), const(1, "HLIL_CONST")))
    unsized["size"] = 2
    unresolved = dict(field_site("0x401010", offset=8, disassembly="mov ax, [rcx+4]"), size=2)
    sized = dict(field_site("0x401020"), size=2)  # the IL's own 4-byte width wins
    arguments = {"analysis": {"sites": [unsized, unresolved, sized]}, "type_name": "Config", "field_offset": 4}
    result = plugin_registry("xref-inspector").dispatch(FIELDS, arguments)
    data = ok(result)
    assert data["target"]["name"] == "Config" and data["target"]["member"] is None
    assert [(row["access"], row["size"], row["field"]) for row in rows(result)] == [
        ("write", 2, None), ("unknown", 2, None), ("write", 4, None)]
    bad = plugin_registry("xref-inspector").dispatch(FIELDS, dict(arguments, analysis={"sites": [dict(sized, size=0)]}))
    assert bad["error"]["code"] == "invalid_input" and "sites[0].size" in bad["error"]["message"]
    xref_site = dict(load_site(), size=4)  # only type-field references carry a recorded size
    assert classify(plugin_registry, [xref_site])["error"]["code"] == "invalid_input"


def test_field_hlil_wins_over_mlil(plugin_registry):
    both = field_site("0x401000")
    both["instructions"].append(instr(
        "MLIL", "x = [rax + 4].d",
        node("MLIL_SET_VAR", ("src", 1)),
        node("MLIL_LOAD_STRUCT", ("src", 2), ints=[{"name": "offset", "value": 4}], size=4), node("MLIL_VAR")))
    assert [row["il_level"] for row in rows(fields(plugin_registry, [both]))] == ["hlil"]


def test_field_edge_cases(plugin_registry):
    whole = fields(plugin_registry, [field_site("0x401000"), field_site("0x401000")], member="")
    assert whole["data"]["target"]["name"] == "Config" and whole["data"]["target"]["member"] is None
    assert whole["data"]["sites"]["duplicates"] == 1
    blank = fields(plugin_registry, [], type_name="   ")
    assert blank["error"]["code"] == "invalid_input" and "type_name is empty" in blank["error"]["message"]
    empty = fields(plugin_registry, [])
    assert empty["ok"] is True and empty["data"]["summary"]["total"] == 0
    deep = [node("HLIL_ADD", ("left", index + 1)) for index in range(80)] + [node("HLIL_VAR")]
    pruned = fields(plugin_registry, [site("0x401000", None, instr("HLIL", "deep", *deep))])
    assert pruned["data"]["sites"]["pruned"] == 1 and pruned["data"]["complete"] is False
    filtered = fields(plugin_registry, [field_site("0x401000"), field_site("0x401010", role="src")],
                      access_kinds=["write"])
    assert [row["address"] for row in rows(filtered)] == ["0x401000"]


# ----------------------------------------------------------------- classify_paths


def paths(plugin_registry, references, **arguments):
    arguments["analysis"] = {"references": references}
    return plugin_registry("xref-inspector").dispatch(PATHS, arguments)


def test_classify_paths(plugin_registry):
    references = [
        {"address": "0x401000", "function": "0x400f00",
         "path": [{"op": "MLIL_ADD", "role": "left"}, {"op": "MLIL_LOAD", "role": "src"},
                  {"op": "MLIL_SET_VAR", "role": "src"}]},
        {"path": [{"op": "HLIL_DEREF", "role": "src"}, {"op": "HLIL_ASSIGN", "role": "dest"}]},
        {"path": [{"op": "MLIL_CALL", "role": "dest"}], "leaf_op": "MLIL_IMPORT"},
        {"path": [{"op": "MLIL_INTRINSIC", "role": "params", "position": 0, "label": "__ldaddal"}]},
        {"path": [{"op": "MLIL_INTRINSIC", "role": "params", "position": 1, "label": "__builtin_memcpy"}]},
        {"path": [{"op": "BOGUS_OP", "role": "src"}]},
        {"path": []},
    ]
    result = paths(plugin_registry, references)
    data = ok(result)
    items = data["references"]["items"]
    assert [item["kinds"] for item in items] == [["read"], ["write"], ["read"], ["read", "write"], ["read"],
                                                 ["unknown"], ["unknown"]]
    assert items[0]["decisive_step"] == {"index": 1, "op": "MLIL_LOAD", "role": "src"}
    assert items[0]["address"] == "0x401000" and items[0]["function"] == "0x400f00"
    assert items[1]["address"] is None and items[6]["decisive_step"] is None
    assert items[5]["unknown_ops"] == ["BOGUS_OP"]
    assert data["summary"] == {"total": 7, "counts": {"read": 4, "write": 1, "addr_taken": 0, "call": 0, "unknown": 2},
                               "unknown_ops": 1}
    assert any("BOGUS_OP" in warning for warning in result["warnings"])


def test_classify_paths_paging_and_many_unknown_ops(plugin_registry):
    references = [{"path": [{"op": f"OP_{index}", "role": "src"}], "leaf_op": f"OP_{index}"} for index in range(30)]
    result = paths(plugin_registry, references, limit=5, offset=25)
    page = result["data"]["references"]
    assert page["returned"] == 5 and page["next_offset"] is None and result["meta"]["truncated"] is True
    assert result["data"]["summary"]["unknown_ops"] == 30 and any(w.endswith("...") for w in result["warnings"])
    assert paths(plugin_registry, references, limit=30)["meta"]["truncated"] is False


def test_classify_paths_empty_and_garbage(plugin_registry):
    empty = paths(plugin_registry, [])
    assert empty["ok"] is True and empty["data"]["summary"]["total"] == 0
    assert any("nothing was classified" in warning for warning in empty["warnings"])
    bad = paths(plugin_registry, [{"path": [{"op": "", "role": "src"}]}])
    assert bad["error"]["code"] == "invalid_input" and "$.analysis.references[0].path[0].op" in bad["error"]["message"]
    weird = paths(plugin_registry, [{"path": [{"op": "<MediumLevelILOperation.MLIL_STORE: 7>", "role": "dst"}]}])
    assert weird["data"]["references"]["items"][0]["kinds"] == ["write"]


def test_classify_paths_unknown_ops_are_bounded_and_clean(plugin_registry):
    # The leaf plus a full 256-step path: 257 distinct unknown operations in one reference.
    longest = {"leaf_op": "LEAF_X", "path": [{"op": f"OP_{index}", "role": "src"} for index in range(256)]}
    evil = {"path": [{"op": "\u202eEVIL\x00\x1b[31m", "role": "src"}]}
    result = paths(plugin_registry, [longest, evil, longest])
    data = ok(result)
    items = data["references"]["items"]
    assert len(items[0]["unknown_ops"]) == 257 and items[0]["unknown_ops"][0] == "LEAF_X"
    assert items[1]["unknown_ops"] == ["�EVIL��[31m"]
    assert data["summary"]["unknown_ops"] == 258
    warning = next(text for text in result["warnings"] if text.startswith("operation names"))
    assert "\u202e" not in warning and "\x00" not in warning and warning.endswith("...")


# ----------------------------------------------------------------- contract: specs, manifest, plugin absence


def test_tool_specs_are_valid():
    assert [spec.name for spec in xref_inspector.TOOLS] == list(TOOLS)
    for spec in xref_inspector.TOOLS:
        assert isinstance(spec, ToolSpec) and spec.requirement == BN_ANALYSIS and spec.plugin == "xref-inspector"
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object" and "path" not in spec.input_schema["properties"]
        assert "analysis" in spec.input_schema["required"] and 1 <= len(spec.bn_sources) <= 16
        assert len(spec.name) <= 40


def test_manifest_matches_the_adapter():
    with open(MANIFEST, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    document = json.loads(raw.decode("utf-8"))
    assert document["plugin_id"] == xref_inspector.PLUGIN_ID and document["package"] == xref_inspector.PACKAGE
    assert document["tools"] == [
        {"name": spec.name, "requirement": spec.requirement, "bn_sources": list(spec.bn_sources)}
        for spec in xref_inspector.TOOLS
    ]


def test_missing_plugin_still_lists_the_tools(registry):
    for name in TOOLS:
        assert registry.get(name) is not None
    result = registry.dispatch(PATHS, {"analysis": {"references": []}})
    assert result["error"]["code"] == "plugin_unavailable"


def test_the_core_is_imported_lazily(monkeypatch, plugin_registry):
    registry = plugin_registry("xref-inspector")
    calls = []
    real = plugins.import_core

    def spy(plugin_id, pkg, module=""):
        calls.append((plugin_id, pkg, module))
        return real(plugin_id, pkg, module)

    monkeypatch.setattr(plugins, "import_core", spy)
    assert registry.dispatch(PATHS, {"analysis": {"references": []}})["ok"] is True
    assert {call[:2] for call in calls} == {("xref-inspector", "xref_inspector")}
    assert {call[2] for call in calls} >= {"classifier", "iltree", "models", "filters"}


def test_an_expired_deadline_is_a_timeout(plugin_registry):
    result = plugin_registry("xref-inspector").dispatch(
        XREFS, {"analysis": analysis(*default_sites()), "start": hex(TARGET)}, deadline=time.monotonic() - 1)
    assert result["error"]["code"] == "timeout"


@requires_real_binaries
@pytest.mark.real_binaries
def test_a_real_binary_is_never_turned_into_analysis(plugin_registry, tmp_path):
    """The tools take Binary Ninja data only: a system binary cannot be passed, so nothing is derived from bytes."""
    found = system_binaries()
    if not found:
        pytest.skip("no system binary on this machine")
    registry = plugin_registry("xref-inspector", allowed_roots=(os.path.dirname(found[0]), str(tmp_path)))
    for name, arguments in ((XREFS, {"analysis": {"sites": []}, "start": "0x1000"}),
                            (FIELDS, {"analysis": {"sites": []}, "type_name": "T", "field_offset": 0}),
                            (PATHS, {"analysis": {"references": []}})):
        result = registry.dispatch(name, dict(arguments, path=found[0]))
        assert result["error"]["code"] == "invalid_input" and result["meta"]["bytes_read"] == 0
