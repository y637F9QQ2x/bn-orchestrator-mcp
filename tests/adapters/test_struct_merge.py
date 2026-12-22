"""struct-merge adapter tests (need a struct-merge checkout: see the plugin_registry fixture in tests/conftest.py).

The registry is built from this adapter only, so the tests do not depend on which other adapters exist.  Every
input is a synthetic structure list built here, shaped like the Binary Ninja MCP server's get_type_info output.
The tools are bn_analysis and read no file; the one test that touches a real system binary (to show that the
tools refuse a path) is gated behind BN_ORCH_REAL_BINARIES.
"""

from __future__ import annotations

import copy
import json
import os
import time
import types

import pytest

from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REPO_ROOT, REQUIRE_PLUGINS
from realbin import requires_real_binaries, system_binaries

from bn_orchestrator import plugins
from bn_orchestrator.adapters import struct_merge
from bn_orchestrator.adapters.base import StrictValidator, TOOL_NAME_PATTERN
from bn_orchestrator.config import Config
from bn_orchestrator.manifest import validate_fragment
from bn_orchestrator.registry import Registry

FIND = "struct-merge.find_duplicates"
DIFF = "struct-merge.diff"
MERGE = "struct-merge.merge"


# ---------------------------------------------------------------------------
# fixtures and builders
# ---------------------------------------------------------------------------

def _registry(extension_paths, allowed_roots):
    plugins.configure(extension_paths)
    config = Config(extension_paths=extension_paths, allowed_roots=allowed_roots, include_timing=False)
    return Registry(list(struct_merge.TOOLS), config)


@pytest.fixture
def reg(tmp_path):
    manager = plugins.PluginManager(PLUGIN_ROOTS)
    if manager.package_dir("struct-merge") is None:
        message = "plugin checkout not found: struct-merge (set BN_EXTENSIONS_PATH)"
        if REQUIRE_PLUGINS:
            pytest.fail(message)
        pytest.skip(message)
    return _registry(PLUGIN_ROOTS, (FIXTURES_DIR, str(tmp_path)))


def m(name, type_, offset, size=None, **extra):
    member = {"name": name, "type": type_, "offset": offset}
    if size is not None:
        member["size"] = size
    member.update(extra)
    return member


def s(name, size, members, **extra):
    struct = {"name": name, "members": members}
    if size is not None:
        struct["size"] = size
    struct.update(extra)
    return struct


def point(name="Point", x="x", y="y"):
    return s(name, 8, [m(x, "int32_t", 0, 4), m(y, "int32_t", 4, 4)])


def linked_families():
    """struct_2 -> struct_3 and struct_7 -> struct_8: identical only through their references."""
    return [
        s("struct_2", 16, [m("child", "struct_3*", 0, 8), m("count", "uint32_t", 8, 4)]),
        s("struct_3", 4, [m("v", "int32_t", 0, 4)]),
        s("struct_7", 16, [m("child", "struct struct_8*", 0, 8), m("count", "uint32_t", 8, 4)]),
        s("struct_8", 4, [m("v", "int32_t", 0, 4)]),
    ]


def node_pair():
    return {
        "structures": [
            s("Node", 16, [m("next", "struct Node*", 0, 8), m("value", "uint32_t", 8, 4)]),
            s("struct_9", 16, [m("next", "struct_9*", 0, 8), m("value", "DWORD", 8, 4), m("flags", "uint32_t", 12)]),
        ],
        "typedefs": [{"name": "DWORD", "type": "uint32_t", "size": 4}],
    }


def ok(result):
    assert result["ok"] is True, result["error"]
    assert result["meta"]["analysis_source"] == "caller_supplied"
    assert result["meta"]["bytes_read"] == 0
    return result["data"]


def err(result, code="invalid_input"):
    assert result["ok"] is False and result["data"] is None
    assert result["error"]["code"] == code, result["error"]
    return result["error"]["message"]


def stand_in(monkeypatch, module, **overrides):
    """Replace attributes of one real core module (reaches defensive branches deterministically)."""
    real_import = plugins.import_core

    def fake(plugin_id, pkg, name=""):
        real = real_import(plugin_id, pkg, name)
        if name != module:
            return real
        namespace = types.SimpleNamespace(**{k: getattr(real, k) for k in dir(real) if not k.startswith("__")})
        for key, value in overrides.items():
            setattr(namespace, key, value)
        return namespace

    monkeypatch.setattr(plugins, "import_core", fake)
    return real_import


# ---------------------------------------------------------------------------
# tool specs and manifest
# ---------------------------------------------------------------------------

def test_tool_specs_are_valid():
    names = [spec.name for spec in struct_merge.TOOLS]
    assert names == [FIND, DIFF, MERGE]
    for spec in struct_merge.TOOLS:
        assert TOOL_NAME_PATTERN.match(spec.name) and len(spec.name) <= 40
        assert spec.requirement == "bn_analysis" and spec.plugin == "struct-merge"
        assert spec.bn_sources == struct_merge.BN_SOURCES
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) == set(spec.data_schema["properties"])
        assert spec.input_schema["properties"]["analysis"]["additionalProperties"] is False
        assert "path" not in spec.input_schema["properties"]
    assert struct_merge.PLUGIN_ID == "struct-merge" and struct_merge.PACKAGE == "struct_merge"
    assert plugins.KNOWN_PLUGINS[struct_merge.PLUGIN_ID] == struct_merge.PACKAGE


def test_manifest_matches_the_tools():
    path = os.path.join(REPO_ROOT, "bn_orchestrator", "manifest", "struct-merge.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    document = validate_fragment(json.loads(raw.decode("utf-8")), "struct-merge.json")
    expected = [{"name": t.name, "requirement": t.requirement, "bn_sources": list(t.bn_sources)}
                for t in struct_merge.TOOLS]
    assert document["tools"] == expected
    assert document["source"] == {"repo": "y637F9QQ2x/struct-merge", "ref": "1.0.4"}


def test_inline_schema_depth_is_bounded():
    member = struct_merge._member_schema(1)
    depth = 0
    while "inline" in member["properties"]:
        member = member["properties"]["inline"]["properties"]["members"]["items"]
        depth += 1
    assert depth == struct_merge.INLINE_LEVELS - 1


def test_missing_plugin_still_lists_the_tools(tmp_path):
    registry = _registry((), (str(tmp_path),))
    for name in (FIND, DIFF, MERGE):
        assert registry.get(name) is not None
    arguments = {FIND: {"analysis": {"structures": []}},
                 DIFF: {"analysis": {"structures": []}, "first": "a", "second": "b"},
                 MERGE: {"analysis": {"structures": []}, "names": ["a", "b"]}}
    for name, args in arguments.items():
        assert registry.dispatch(name, args)["error"]["code"] == "plugin_unavailable"


# ---------------------------------------------------------------------------
# find_duplicates
# ---------------------------------------------------------------------------

def test_find_duplicates_recognizes_linked_families(reg):
    data = ok(reg.dispatch(FIND, {"analysis": {"structures": linked_families()}}))
    # identical only because the references resolve to supplied structures that are identical themselves
    assert [(g["kind"], g["names"]) for g in data["groups"]["items"]] == [
        ("identical", ["struct_2", "struct_7"]), ("identical", ["struct_3", "struct_8"])]
    assert data["counts"] == {"identical": 2, "layout": 0, "similar": 0}


def vectors():
    return [s("Vec3d", 24, [m("x", "double", 0, 8), m("y", "double", 8, 8), m("z", "double", 16, 8)]),
            s("struct_11", 16, [m("x", "double", 0, 8), m("y", "double", 8, 8)])]


def test_find_duplicates_groups(reg):
    structures = linked_families() + [node_pair()["structures"][0], point(), point("struct_5", "field_0"),
                                      point("Range", "start", "end")] + vectors()
    data = ok(reg.dispatch(FIND, {"analysis": {"structures": structures}}))
    groups = data["groups"]["items"]
    # the plugin scans the structures sorted by name (case-insensitively), whatever order they were supplied in
    assert [(g["kind"], g["names"]) for g in groups] == [
        ("identical", ["struct_3", "struct_8"]),
        ("layout", ["Node", "struct_2", "struct_7"]),
        ("layout", ["Point", "Range", "struct_5"]),
        ("similar", ["struct_11", "Vec3d"]),
    ]
    assert ok(reg.dispatch(FIND, {"analysis": {"structures": structures[::-1]}}))["groups"] == data["groups"]
    assert groups[1]["identical_subsets"] == [["struct_2", "struct_7"]] and groups[1]["score"] is None
    similar = groups[3]
    assert similar["score"] == 1.0 and similar["size"] == 24 and similar["min_size"] == 16
    assert [(x["member"]["name"], x["count"]) for x in similar["shared"]] == [("x", 2), ("y", 2)]
    assert [g["number"] for g in groups] == [1, 2, 3, 4] and all(g["mergeable"] for g in groups)
    assert data["scanned"] == len(structures) and data["considered"] == len(structures)
    assert data["exhaustive"] is True and data["similar_searched"] is True and data["report"] is None
    assert data["counts"] == {"identical": 1, "layout": 2, "similar": 1} and data["threshold"] == 0.5
    strict = ok(reg.dispatch(FIND, {"analysis": {"structures": vectors()}, "threshold": 1.0}))
    assert strict["counts"]["similar"] == 1


def test_find_duplicates_without_similarity_and_paging(reg):
    structures = linked_families() + node_pair()["structures"]
    result = reg.dispatch(FIND, {"analysis": {"structures": structures}, "similar": False, "limit": 1})
    data = ok(result)
    assert data["similar_searched"] is False and data["counts"]["similar"] == 0
    assert data["groups"]["returned"] == 1 and data["groups"]["next_offset"] == 1
    assert result["meta"]["truncated"] is True


def test_find_duplicates_on_empty_input(reg):
    result = reg.dispatch(FIND, {"analysis": {"structures": []}})
    data = ok(result)
    assert data["groups"]["items"] == [] and data["scanned"] == 0
    assert any("no duplicate" in w for w in result["warnings"])


def test_find_duplicates_skips_structures_without_members(reg):
    result = reg.dispatch(FIND, {"analysis": {"structures": [s("Opaque", 0, []), point(), point("P2")]}})
    data = ok(result)
    assert data["scanned"] == 3 and data["considered"] == 2
    assert any("without data members" in w for w in result["warnings"])


def test_find_duplicates_report_and_caps(reg, monkeypatch):
    monkeypatch.setattr(struct_merge, "MAX_REPORT_CHARS", 40)
    monkeypatch.setattr(struct_merge, "MAX_GROUP_NAMES", 2)
    monkeypatch.setattr(struct_merge, "MAX_SUBSETS", 1)
    monkeypatch.setattr(struct_merge, "MAX_SHARED_ROWS", 1)
    one = lambda name, member: s(name, 4, [m(member, "int32_t", 0, 4)])  # noqa: E731
    # a same-layout group with two identical subsets and one structure of its own
    layout = [one("A1", "a"), one("A2", "a"), one("B1", "b"), one("B2", "b"), one("C1", "c")]
    # three identical structures
    identical = [point(f"P{i}") for i in range(3)]
    result = reg.dispatch(FIND, {"analysis": {"structures": layout + identical + node_pair()["structures"]},
                                 "include_report": True})
    data = ok(result)
    assert len(data["report"]) == 40 and data["report"].startswith("# Duplicate")
    groups = {g["kind"]: g for g in data["groups"]["items"]}
    assert groups["identical"]["names"] == ["P0", "P1"] and groups["identical"]["names_total"] == 3
    assert groups["layout"]["identical_subsets"] == [["A1", "A2"]]
    assert len(groups["similar"]["shared"]) == 1
    assert result["meta"]["truncated"] is True
    assert any("only the first 2 of 3" in w for w in result["warnings"])
    assert any("report was cut" in w for w in result["warnings"])


def test_find_duplicates_core_truncation_and_rejection(reg, monkeypatch):
    real_import = plugins.import_core
    compare = real_import("struct-merge", "struct_merge", "compare")

    def truncated_scan(structs, **kwargs):
        scan = compare.scan_duplicates(structs, **kwargs)
        return compare.DuplicateScan(scan.groups, scan.scanned, True, scan.similar)

    stand_in(monkeypatch, "compare", scan_duplicates=truncated_scan)
    result = reg.dispatch(FIND, {"analysis": {"structures": [point(), point("P2")]}})
    assert ok(result)["exhaustive"] is False and result["meta"]["truncated"] is True
    errors = real_import("struct-merge", "struct_merge", "errors")

    def rejecting(structs, **kwargs):
        raise errors.MergeError("more than 500000 structures to scan")

    stand_in(monkeypatch, "compare", scan_duplicates=rejecting)
    assert "more than 500000" in err(reg.dispatch(FIND, {"analysis": {"structures": [point()]}}))


# ---------------------------------------------------------------------------
# diff
# ---------------------------------------------------------------------------

def test_diff_similar_structures(reg):
    data = ok(reg.dispatch(DIFF, {"analysis": node_pair(), "first": "Node", "second": "struct_9"}))
    assert data["identical"] is False and data["similarity"] == 0.8 and data["similarity_score"] == 1.0
    assert data["counts"] == {"matching": 2, "conflicts": 0, "first_only": 0, "second_only": 1, "equivalent": 0}
    assert data["second_only"][0]["name"] == "flags" and data["second_only"][0]["size"] == 4
    assert data["first"] == {"name": "Node", "kind": "struct", "size": 16, "member_count": 2}


def test_diff_conflicts_equivalent_and_report(reg):
    a = s("A", 24, [m("x", "int32_t", 0, 4), m("y", "float", 4, 4), m("w", "int64_t", 8, 8),
                    m("pos", "struct { int32_t a; int32_t b; }", 16, 8,
                      inline={"members": [m("a", "int32_t", 0, 4), m("b", "int32_t", 4, 4)]})])
    b = s("B", 24, [m("x2", "int32_t", 0, 4), m("y", "int32_t", 4, 4), m("lo", "int32_t", 8, 4),
                    m("hi", "int32_t", 12, 4), m("a", "int32_t", 16, 4), m("b", "int32_t", 20, 4)], kind="class")
    args = {"analysis": {"structures": [a, b]}, "first": "A", "second": "B", "include_report": True, "limit": 1}
    result = reg.dispatch(DIFF, args)
    data = ok(result)
    assert data["second"]["kind"] == "class"
    assert data["counts"]["conflicts"] >= 3 and data["counts"]["equivalent"] == 1
    assert data["conflicts"]["returned"] == 1 and result["meta"]["truncated"] is True
    pairs = ok(reg.dispatch(DIFF, dict(args, limit=100)))["conflicts"]["items"]
    assert {p["kind"] for p in pairs} == {"name", "type", "layout"}
    assert data["equivalent"][0]["first"][0]["inline"] == "struct"
    assert data["report"].startswith("# Compare A and B")
    assert data["similarity_score"] is None


def test_diff_caps_lists(reg, monkeypatch):
    monkeypatch.setattr(struct_merge, "MAX_LISTED", 1)
    monkeypatch.setattr(struct_merge, "MAX_EQUIVALENT", 0)
    a = s("A", 16, [m("x", "int32_t", 0, 4), m("y", "int32_t", 4, 4), m("p", "int32_t", 8, 4), m("q", "int32_t", 12, 4)])
    b = s("B", 16, [m("x", "int32_t", 0, 4), m("y", "int32_t", 4, 4)])
    result = reg.dispatch(DIFF, {"analysis": {"structures": [a, b]}, "first": "A", "second": "B"})
    data = ok(result)
    assert len(data["matching"]) == 1 and len(data["first_only"]) == 1
    assert data["counts"]["matching"] == 2 and data["counts"]["first_only"] == 2
    assert result["meta"]["truncated"] is True


def test_diff_struct_against_union(reg):
    u = s("U", 4, [m("i", "int32_t", 0, 4), m("f", "float", 0, 4)], kind="union")
    result = reg.dispatch(DIFF, {"analysis": {"structures": [point("P", "i", "j"), u]}, "first": "P", "second": "U"})
    ok(result)
    assert any("cannot be merged" in w for w in result["warnings"])


def test_diff_input_errors(reg):
    analysis = {"structures": [point()]}
    assert "not one of the supplied structures" in err(reg.dispatch(DIFF, {"analysis": analysis, "first": "Point",
                                                                         "second": "Nope"}))
    assert "same structure" in err(reg.dispatch(DIFF, {"analysis": analysis, "first": "Point", "second": "Point"}))
    assert "not one of" in err(reg.dispatch(DIFF, {"analysis": {"structures": []}, "first": "a", "second": "b"}))


def test_diff_core_truncation_and_rejection(reg, monkeypatch):
    real_import = plugins.import_core
    compare = real_import("struct-merge", "struct_merge", "compare")
    errors = real_import("struct-merge", "struct_merge", "errors")

    def truncated(a, b, canon=None):
        r = compare.compare_structs(a, b, canon)
        return compare.CompareResult(r.matching, r.conflicts, r.a_only, r.b_only, True, r.same_bases, r.equivalent)

    stand_in(monkeypatch, "compare", compare_structs=truncated)
    args = {"analysis": {"structures": [point(), point("P2")]}, "first": "Point", "second": "P2"}
    result = reg.dispatch(DIFF, args)
    assert ok(result)["exhaustive"] is False and result["meta"]["truncated"] is True

    def rejecting(a, b, canon=None):
        raise errors.MergeError("compare_structs needs two StructDef objects")

    stand_in(monkeypatch, "compare", compare_structs=rejecting)
    assert "comparison rejected" in err(reg.dispatch(DIFF, args))


# ---------------------------------------------------------------------------
# merge
# ---------------------------------------------------------------------------

def test_merge_preview(reg):
    data = ok(reg.dispatch(MERGE, {"analysis": node_pair(), "names": ["Node", "struct_9"], "include_report": True}))
    assert data["target"] == "Node" and data["sources"] == ["Node", "struct_9"] and data["policy"] == "prefer_named"
    merged = data["merged"]
    assert [(x["offset"], x["name"], x["type"]) for x in merged["members"]] == [
        (0, "next", "struct Node*"), (8, "value", "DWORD"), (12, "flags", "uint32_t")]
    assert merged["size"] == 16 and merged["members_total"] == 3
    assert data["conflict_counts"] == {"real": 0, "reconciled": 2}
    assert {c["kept_from"] for c in data["conflicts"]["items"]} == {"Node", "struct_9"}
    assert data["rewrite"]["substitutions"] == [{"old": "struct_9", "new": "Node"}]
    assert data["rewrite"]["removals"] == ["struct_9"] and data["rewrite"]["usages_planned"] is False
    assert data["report"].startswith("# Merge preview: Node")


def conflicting():
    return {"structures": [s("A", 8, [m("v", "int32_t", 0, 4), m("k", "int32_t", 4, 4)]),
                           s("B", 8, [m("w", "float", 0, 4), m("k", "int32_t", 4, 4)])]}


def test_merge_conflicts_choices_and_decisions(reg):
    result = reg.dispatch(MERGE, {"analysis": conflicting(), "names": ["A", "B"]})
    data = ok(result)
    assert data["conflict_counts"]["real"] >= 1
    assert any("real conflict" in w for w in result["warnings"])
    variant = next(c for c in data["choices"] if c["kind"] == "variant")
    assert variant["chosen"] == variant["default"] and len(variant["options"]) == 3
    other = 1 - variant["default"]
    decided = ok(reg.dispatch(MERGE, {"analysis": conflicting(), "names": ["A", "B"],
                                      "decisions": [{"choice_id": variant["choice_id"], "option": other}]}))
    again = next(c for c in decided["choices"] if c["choice_id"] == variant["choice_id"])
    assert again["chosen"] == other
    assert decided["merged"]["members"] != data["merged"]["members"]
    union = ok(reg.dispatch(MERGE, {"analysis": conflicting(), "names": ["A", "B"], "policy": "union_on_conflict"}))
    assert union["merged"]["members"][0]["inline"] == "union"


def test_merge_decision_errors(reg):
    data = ok(reg.dispatch(MERGE, {"analysis": conflicting(), "names": ["A", "B"]}))
    cid = data["choices"][0]["choice_id"]
    base = {"analysis": conflicting(), "names": ["A", "B"]}
    assert "does not exist" in err(reg.dispatch(MERGE, dict(base, decisions=[{"choice_id": cid, "option": 99}])))
    assert "repeats" in err(reg.dispatch(MERGE, dict(base, decisions=[{"choice_id": cid, "option": 0}] * 2)))
    assert "unknown choice_id" in err(reg.dispatch(MERGE, dict(base, decisions=[{"choice_id": "0" * 16,
                                                                                "option": 0}])))


def test_merge_cascade_and_rewrite_sites(reg):
    structures = linked_families() + [s("Holder", 16, [m("inner", "struct_7", 0, 16)])]
    typedefs = [{"name": "PS7", "type": "struct_7*", "size": 8}]
    result = reg.dispatch(MERGE, {"analysis": {"structures": structures, "typedefs": typedefs},
                                  "names": ["struct_2", "struct_7"]})
    data = ok(result)
    assert data["cascade"] == [{"target": "struct_3", "sources": ["struct_3", "struct_8"], "size": 4,
                                "member_count": 1, "conflicts_real": 0, "conflicts_reconciled": 0}]
    assert data["conflict_counts"]["real"] == 0
    subs = {(x["old"], x["new"]) for x in data["rewrite"]["substitutions"]}
    assert subs == {("struct_7", "struct_2"), ("struct_8", "struct_3")}
    kinds = {(site["kind"], site["owner"]) for site in data["rewrite"]["sites"]}
    assert ("member", "Holder") in kinds and ("typedef", "PS7") in kinds
    assert any("cascade" in w for w in result["warnings"])
    alone = ok(reg.dispatch(MERGE, {"analysis": {"structures": structures}, "names": ["struct_2", "struct_7"],
                                    "cascade": False, "include_report": True}))
    # without the cascade struct_3* and struct_8* are different types: a real conflict
    assert alone["cascade"] == [] and alone["conflict_counts"]["real"] == 1


def test_merge_with_a_cascade_report(reg):
    data = ok(reg.dispatch(MERGE, {"analysis": {"structures": linked_families()}, "names": ["struct_2", "struct_7"],
                                   "include_report": True}))
    assert "Also merged" in data["report"]


def test_merge_new_name_and_bases(reg):
    structures = [
        s("Base", 4, [m("id", "int32_t", 0, 4)]),
        s("Derived", 8, [m("flags", "uint32_t", 4, 4)], bases=[{"name": "Base", "offset": 0}]),
        s("Other", 8, [m("id", "int32_t", 0, 4), m("flags", "uint32_t", 4, 4)]),
        s("Loop1", 8, [m("a", "int32_t", 4, 4)], bases=[{"name": "Loop2", "offset": 0, "width": 4},
                                                        {"name": "Missing", "offset": 0, "width": 4}]),
        s("Loop2", 8, [m("b", "int32_t", 4, 4)], bases=[{"name": "Loop1", "offset": 0, "width": 4}]),
        s("Plain", 8, [m("a", "int32_t", 4, 4)]),
    ]
    data = ok(reg.dispatch(MERGE, {"analysis": {"structures": structures}, "names": ["Derived", "Other"],
                                   "name": "Merged"}))
    assert data["target"] == "Merged"
    assert [x["name"] for x in data["merged"]["members"] if not x["padding"]] == ["flags"]
    assert {x["old"] for x in data["rewrite"]["substitutions"]} == {"Derived", "Other"}
    # inherited members are collected through a base cycle and a base that was not supplied without looping;
    # the plan then refuses the cycle the bases form
    loops = err(reg.dispatch(MERGE, {"analysis": {"structures": structures}, "names": ["Loop1", "Plain"]}))
    assert "would contain itself by value: Loop1 -> Loop2 -> Loop1" in loops
    refused = err(reg.dispatch(MERGE, {"analysis": {"structures": structures}, "names": ["Loop1", "Loop2"]}))
    assert "its own base structure" in refused


def test_merge_input_errors(reg):
    u = s("U", 4, [m("i", "int32_t", 0, 4), m("f", "float", 0, 4)], kind="union")
    analysis = {"structures": [point(), point("P2"), u]}
    assert "unions can only be merged" in err(reg.dispatch(MERGE, {"analysis": analysis, "names": ["Point", "U"]}))
    assert "at least two different" in err(reg.dispatch(MERGE, {"analysis": analysis, "names": ["Point", "Point"]}))
    assert "not one of" in err(reg.dispatch(MERGE, {"analysis": analysis, "names": ["Point", "Nope"]}))
    assert "not being merged" in err(reg.dispatch(MERGE, {"analysis": analysis, "names": ["Point", "P2"],
                                                          "name": "U"}))
    assert "not one of" in err(reg.dispatch(MERGE, {"analysis": {"structures": []}, "names": ["a", "b"]}))


def test_merge_self_containment_is_refused(reg):
    structures = [s("A", 4, [m("x", "int32_t", 0, 4)]), s("B", 8, [m("a", "A", 0, 4), m("y", "int32_t", 4, 4)])]
    message = err(reg.dispatch(MERGE, {"analysis": {"structures": structures}, "names": ["B", "A"]}))
    assert "contain itself" in message


def test_merge_caps(reg, monkeypatch):
    monkeypatch.setattr(struct_merge, "MAX_MERGED_MEMBERS", 1)
    monkeypatch.setattr(struct_merge, "MAX_CHOICES", 0)
    monkeypatch.setattr(struct_merge, "MAX_SITES", 0)
    structures = conflicting()["structures"] + [s("H", 8, [m("b", "B", 0, 8)])]
    result = reg.dispatch(MERGE, {"analysis": {"structures": structures}, "names": ["A", "B"], "limit": 1})
    data = ok(result)
    assert len(data["merged"]["members"]) == 1 and data["merged"]["members_total"] == 2
    assert data["choices"] == [] and data["rewrite"]["sites"] == [] and data["rewrite"]["sites_total"] == 1
    assert result["meta"]["truncated"] is True


# ---------------------------------------------------------------------------
# building the model from the supplied analysis (truncated, empty, garbage input)
# ---------------------------------------------------------------------------

def find(reg, structures, typedefs=None, **extra):
    analysis = {"structures": structures}
    if typedefs is not None:
        analysis["typedefs"] = typedefs
    return reg.dispatch(FIND, dict(extra, analysis=analysis))


@pytest.mark.parametrize("arguments, fragment", [
    ({"analysis": "garbage"}, "$.analysis"),
    ({"analysis": {"structures": "nope"}}, "$.analysis.structures"),
    ({"analysis": {"structures": [{"name": "A"}]}}, "$.analysis.structures[0]"),
    ({"analysis": {"structures": [], "functions": []}}, "$.analysis"),
    ({"analysis": {"structures": [s("A", 4, [m("x", "int", -1, 4)])]}}, "$.analysis.structures[0].members[0]"),
    ({"analysis": {"structures": []}, "threshold": 2}, "$.threshold"),
    ({}, "$"),
])
def test_garbage_arguments_are_rejected_by_the_schema(reg, arguments, fragment):
    assert fragment in err(reg.dispatch(FIND, arguments))


def test_truncated_structure_is_rejected_with_its_path(reg):
    # the member list says 8 bytes, the structure only 6: a cut-off definition
    message = err(find(reg, [point(), s("Cut", 6, [m("x", "int32_t", 0, 4), m("y", "int32_t", 4, 4)])]))
    assert message.startswith("$.analysis.structures[1]:") and "ends past the size" in message


def test_model_errors(reg):
    cases = [
        ([point(), point()], "supplied twice"),
        ([s("A", None, [m("x", "int32_t", 0)])], "has no size and is the last member"),
        ([s("A", 4, [m("x", "int32_t", 8)])], "has no size and is the last member"),
        ([s("A", 4, [m("x\x00", "int32_t", 0, 4)])], "members[0]: member name contains a NUL"),
        ([s("A\x00", 4, [m("x", "int32_t", 0, 4)])], "structures[0]: structure name contains a NUL"),
        ([s("A", 8, [m("in", "struct {}", 0, 4, inline={"members": [m("z", "int32_t", 2, 4)]})])], ".inline:"),
        ([s("A", 8, [], bases=[{"name": "Gone", "offset": 0}])], "give the width of the base"),
        ([s("A", 8, [], bases=[{"name": "Gone", "offset": 1 << 32, "width": 4}])], "bases[0]:"),
        ([s("A", 8, [], bases=[{"name": "Gone", "offset": 6, "width": 4}])], "ends past the size"),
    ]
    for structures, fragment in cases:
        assert fragment in err(find(reg, structures)), fragment


def test_typedef_errors_and_self_alias(reg):
    assert "defined twice" in err(find(reg, [point()], [{"name": "T", "type": "int"}, {"name": "T", "type": "int"}]))
    assert "defined twice" in err(find(reg, [point()], [{"name": "Point", "type": "int"}]))
    assert "typedefs[0]:" in err(find(reg, [point()], [{"name": "T\x00", "type": "int"}]))
    # ``typedef struct Point Point`` names the structure itself and is skipped
    ok(find(reg, [point()], [{"name": "Point", "type": "struct Point"}]))


def test_inferred_sizes_bit_fields_padding_and_inline_union(reg):
    flags = s("Flags", None, [
        m("lo", "uint8_t", 0, bit_position=0, bit_width=4),
        m("hi", "uint8_t", 0, bit_position=4, bit_width=4),
        m("__padding_1", "char[3]", 1, 3),
        m("u", "union { int32_t i; float f; }", 4, 4,
          inline={"kind": "union", "members": [m("i", "int32_t", 0), m("f", "float", 0)]}),
        m("tail", "int32_t", 8, 4, is_padding=False),
    ])
    copy_ = copy.deepcopy(flags)
    copy_["name"] = "Flags2"
    result = find(reg, [flags, copy_], include_report=True)
    data = ok(result)
    assert data["counts"]["identical"] == 1
    assert any("member size(s) were not supplied" in w for w in result["warnings"])
    diff = ok(reg.dispatch(DIFF, {"analysis": {"structures": [flags, copy_]}, "first": "Flags", "second": "Flags2"}))
    assert diff["identical"] is True
    bits = {x["first"]["name"]: x["first"] for x in diff["matching"]}
    assert bits["hi"]["bit_position"] == 4 and bits["hi"]["bit_width"] == 4 and bits["hi"]["size"] == 1
    assert bits["u"]["inline"] == "union" and "__padding_1" not in bits


def test_type_text_references_in_a_model(reg):
    structures = [
        s("Foo", 8, [m("a", "int64_t", 0, 8)]),
        s("Bar", 64, [
            m("p", "Foo*[2]", 0, 16),       # array of pointers
            m("q", "Foo**", 16, 3),          # an odd pointer width: 8 is assumed
            m("r", "Foo[0x2]", 24, 16),     # hex array count
            m("big", "Foo[99999999999]", 40, 8),  # implausible count: compared as text
            m("t", "const T*", 48, 8),       # typedef reference
            m("f", "void (*)(Foo*)", 56, 8),  # not a simple type text
        ]),
    ]
    data = ok(find(reg, structures, [{"name": "T", "type": "Foo"}]))
    assert data["scanned"] == 2 and data["groups"]["items"] == []


def test_type_expressions_built_from_text(reg):  # reg: skips without the plugin checkout
    typeexpr = plugins.import_core("struct-merge", "struct_merge", "typeexpr")
    errors = plugins.import_core("struct-merge", "struct_merge", "errors")
    core = types.SimpleNamespace(typeexpr=typeexpr, errors=errors)
    widths = {"Foo": 8}
    expr = struct_merge._type_expr(core, "struct Foo*[2]", 16, widths)
    assert expr.kind == "array" and expr.count == 2 and expr.target.kind == "pointer" and expr.target.width == 8
    assert struct_merge._type_expr(core, "Foo**", 3, widths).width == 8
    assert struct_merge._type_expr(core, "Foo[0x3]", 24, widths).count == 3
    assert struct_merge._type_expr(core, "Foo[99999999999]", 8, widths) is None
    assert struct_merge._type_expr(core, "Bar*", 8, widths) is None
    assert struct_merge._type_expr(core, "Foo", 8, widths).name == "Foo"


def test_function_pointer_expressions_match_the_plugin(reg):  # reg: skips without the plugin checkout
    typeexpr = plugins.import_core("struct-merge", "struct_merge", "typeexpr")
    errors = plugins.import_core("struct-merge", "struct_merge", "errors")
    canon = plugins.import_core("struct-merge", "struct_merge", "canon")
    core = types.SimpleNamespace(typeexpr=typeexpr, errors=errors, canon=canon)
    T = typeexpr.TypeExpr
    widths = {"Foo": 24}
    expr = lambda text, size=8: struct_merge._type_expr(core, text, size, widths)  # noqa: E731
    # what bn_adapter.expr_from_bn builds for Binary Ninja's ``void (*)(struct Foo* item)``
    assert expr("void (*)(struct Foo* item)") == T.pointer(
        T.function(T.leaf("void"), [T.pointer(T.named("Foo", "struct", 24), 8)]), 8)
    assert expr("Foo* (* cb)(unsigned int, char* name, ...)", 4) == T.pointer(
        T.function(T.pointer(T.named("Foo", "", 24), 4), [T.leaf("unsigned int"), T.leaf("char*")]), 4)
    assert expr("int32_t (**)(void)") == T.pointer(T.pointer(T.function(T.leaf("int32_t"), []), 8), 8)
    assert expr("int32_t (*)()", 3).width == 8
    for text in ("void (*)(int (*)(int))", "void (Foo)(int)", "(*)(int)", "void (*)(int) x", "void (*)(int,)",
                 "void (*)(Foo" + "*" * 70 + ")", "void (*)(x])", "void )(*(int)", "void ))(*(int"):
        assert expr(text) is None, text
    assert expr("void (*)(Foo[99999999999])").target.params[0] == T.leaf("Foo[99999999999]")
    stand_in_errors = types.SimpleNamespace(ModelError=errors.ModelError)
    broken = types.SimpleNamespace(TypeExpr=types.SimpleNamespace(
        named=T.named, leaf=T.leaf, function=T.function,
        pointer=lambda *a: (_ for _ in ()).throw(errors.ModelError("too deep"))))
    assert struct_merge._type_expr(types.SimpleNamespace(typeexpr=broken, errors=stand_in_errors, canon=canon),
                                   "void (*)(int)", 8, widths) is None


def test_suffix_levels():
    levels = struct_merge._suffix_levels
    assert levels("int32_t") == 0 and levels("") == 0 and levels("   ") == 0
    assert levels("char* const*[2] [0x3] volatile ") == 4
    assert levels("x]") == -1 and levels("x]*") == -1 and levels("[x]]") == 1
    assert levels("myconst*") == 1 and levels("const") == 0


def test_function_pointer_members_are_retyped_by_a_merge(reg):
    structures = [point(), point("P2"),
                  s("Holder", 16, [m("cb", "void (*)(struct P2* item)", 0, 8), m("v", "int32_t (*)(void)", 8, 8)])]
    data = ok(reg.dispatch(MERGE, {"analysis": {"structures": structures}, "names": ["Point", "P2"]}))
    assert [(x["owner"], x["location"], x["old_type"], x["new_type"]) for x in data["rewrite"]["sites"]] == [
        ("Holder", "cb @ 0x0", "void (*)(struct P2* item)", "void (*)(struct Point* item)")]


def test_deep_base_chains_stop(reg):
    chain = [s(f"L{i}", 8, [m(f"v{i}", "int32_t", 4, 4)], bases=[{"name": f"L{i + 1}", "offset": 0, "width": 4}])
             for i in range(20)]
    chain.append(s("L20", 4, [m("root", "int32_t", 0, 4)]))
    chain.append(s("Other", 8, [m("root", "int32_t", 0, 4), m("v0", "int32_t", 4, 4)]))
    data = ok(reg.dispatch(MERGE, {"analysis": {"structures": chain}, "names": ["L0", "Other"]}))
    assert data["target"] == "L0"


def test_a_timeout_before_the_core_runs(reg):
    result = reg.dispatch(FIND, {"analysis": {"structures": [point()]}}, deadline=time.monotonic() - 1)
    assert result["error"]["code"] == "timeout"


# ---------------------------------------------------------------------------
# real system binaries (opt-in): the tools never read files
# ---------------------------------------------------------------------------

@requires_real_binaries
@pytest.mark.real_binaries
def test_tools_refuse_a_path_to_a_real_binary(tmp_path):
    binaries = system_binaries()
    if not binaries:
        pytest.skip("no system binary found")
    cmd = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "cmd.exe")
    if os.path.isfile(cmd):
        binaries.append(os.path.realpath(cmd))
    registry = _registry(PLUGIN_ROOTS, tuple({os.path.dirname(b) for b in binaries}) + (str(tmp_path),))
    for binary in binaries:
        for name, args in _path_arguments().items():
            assert registry.dispatch(name, args)["ok"] is True
            result = registry.dispatch(name, dict(args, path=binary))
            assert result["error"]["code"] == "invalid_input" and "'path'" in result["error"]["message"]
            assert result["meta"]["bytes_read"] == 0


def _path_arguments():
    analysis = {"structures": [point(), point("P2")]}
    return {FIND: {"analysis": analysis}, DIFF: {"analysis": analysis, "first": "Point", "second": "P2"},
            MERGE: {"analysis": analysis, "names": ["Point", "P2"]}}


def test_tools_refuse_any_path(reg, tmp_path):
    """bn_analysis tools never read a file: missing, directory, empty, random and truncated files are all refused."""
    empty = tmp_path / "empty.bin"
    empty.write_bytes(b"")
    noise = tmp_path / "noise.bin"
    noise.write_bytes(os.urandom(4096))
    cut = tmp_path / "cut.bin"
    cut.write_bytes(bytes([0x4D, 0x5A, 0x90, 0x00]))  # a PE header cut after four bytes
    for path in (str(tmp_path / "missing.exe"), str(tmp_path), str(empty), str(noise), str(cut)):
        for name, args in _path_arguments().items():
            result = reg.dispatch(name, dict(args, path=path))
            assert result["error"]["code"] == "invalid_input" and "'path'" in result["error"]["message"]
            assert result["meta"]["bytes_read"] == 0


# ---------------------------------------------------------------------------
# hardening: Binary Ninja's bit-field layout, deep type texts, paging bounds, core recursion
# ---------------------------------------------------------------------------

def test_bit_fields_with_normalized_offsets_fit_the_structure(reg):
    """Binary Ninja keeps bit_position in 0..7 by moving the offset forward, and reports the storage type's width:
    ``uint32_t lo:10; uint32_t hi:10; uint32_t rest:12;`` -- the plugin sizes each by the bytes its bits touch."""
    packed = s("Packed", 4, [m("lo", "uint32_t", 0, 4, bit_position=0, bit_width=10),
                             m("hi", "uint32_t", 1, 4, bit_position=2, bit_width=10),
                             m("rest", "uint32_t", 2, 4, bit_position=4, bit_width=12)])
    other = copy.deepcopy(packed)
    other["name"] = "struct_40"
    for member, name in zip(other["members"], ("field_0", "field_1", "field_2")):
        member["name"] = name
    analysis = {"structures": [packed, other]}
    data = ok(reg.dispatch(FIND, {"analysis": analysis}))
    assert [(g["kind"], g["names"]) for g in data["groups"]["items"]] == [("layout", ["Packed", "struct_40"])]
    merged = ok(reg.dispatch(MERGE, {"analysis": analysis, "names": ["Packed", "struct_40"]}))["merged"]
    assert merged["size"] == 4
    assert [(x["offset"], x["name"], x["size"], x["bit_position"], x["bit_width"]) for x in merged["members"]] == [
        (0, "lo", 2, 0, 10), (1, "hi", 2, 2, 10), (2, "rest", 2, 4, 12)]


def test_bit_field_errors(reg):
    cases = [
        (m("b", "uint8_t", 0, 1, bit_position=3), "bit_position is set but bit_width is 0"),
        (m("b", "uint8_t", 0, 1, bit_position=3, bit_width=7), "does not fit its 1-byte storage type"),
    ]
    for member, fragment in cases:
        message = err(find(reg, [s("A", 4, [member])]))
        assert message.startswith("$.analysis.structures[0].members[0]:") and fragment in message


def test_deep_type_texts_are_refused(reg):
    message = err(find(reg, [s("A", 8, [m("x", "int" + "[1]" * 5000, 0, 8)])]))
    assert message.startswith("$.analysis.structures[0].members[0]:") and "pointer/array levels" in message
    assert "typedefs[0]: the type text has more than 64" in err(find(reg, [point()], [{"name": "T", "type": "char" + "*" * 65}]))
    ok(find(reg, [s("A", 8, [m("x", "char" + "*" * 64, 0, 8)])]))
    # a stray ']' (also behind qualifiers the core drops) is refused instead of failing inside the core
    for text in ("x]", "char] *", "x] restrict", "x] struct "):
        assert "a ']' without its '['" in err(find(reg, [s("A", 8, [m("x", text, 0, 8)]), point()])), text


def test_paging_offsets_are_bounded(reg):
    analysis = {"structures": [point(), point("P2")]}
    arguments = {FIND: {"analysis": analysis}, DIFF: {"analysis": analysis, "first": "Point", "second": "P2"},
                 MERGE: {"analysis": analysis, "names": ["Point", "P2"]}}
    for name, args in arguments.items():
        assert "$.offset" in err(reg.dispatch(name, dict(args, offset=1 << 70)))
        data = ok(reg.dispatch(name, dict(args, offset=struct_merge.MAX_OFFSET)))
        assert any(value.get("returned") == 0 for value in data.values() if isinstance(value, dict))


def test_a_core_recursion_is_an_input_error(reg, monkeypatch):
    def overflowing(*args, **kwargs):
        raise RecursionError("maximum recursion depth exceeded")

    stand_in(monkeypatch, "compare", scan_duplicates=overflowing)
    assert "nested too deeply" in err(reg.dispatch(FIND, {"analysis": {"structures": [point()]}}))


def test_huge_array_counts_are_compared_as_text(reg):
    """A count literal past Python's integer string-conversion limit is not an internal error."""
    huge = ["A[" + "1" * 5000 + "]", "A[0x" + "f" * 5000 + "]", "void (*)(A[" + "1" * 5000 + "] x)"]
    for text in huge:
        structures = [s("A", 8, [m("x", "int32_t", 0, 4)]), s("B", 8, [m("p", text, 0, 8)])]
        ok(find(reg, structures, [{"name": "T", "type": text}]))
    typeexpr = plugins.import_core("struct-merge", "struct_merge", "typeexpr")
    errors = plugins.import_core("struct-merge", "struct_merge", "errors")
    core = types.SimpleNamespace(typeexpr=typeexpr, errors=errors)
    assert struct_merge._type_expr(core, huge[0], 8, {"A": 8}) is None
    # leading zeros are not significant digits: the count is still read
    assert struct_merge._type_expr(core, "A[" + "0" * 40 + "3]", 24, {"A": 8}).count == 3
    assert struct_merge._type_expr(core, "A[0x" + "0" * 40 + "2]", 16, {"A": 8}).count == 2


def test_merge_name_must_not_be_a_supplied_typedef(reg):
    analysis = {"structures": [point("X"), point("Y")],
                "typedefs": [{"name": "DWORD", "type": "uint32_t", "size": 4}, {"name": "Xt", "type": "struct X"}]}
    for name in ("DWORD", "Xt"):
        message = err(reg.dispatch(MERGE, {"analysis": analysis, "names": ["X", "Y"], "name": name}))
        assert "is a supplied typedef" in message, name
    assert ok(reg.dispatch(MERGE, {"analysis": analysis, "names": ["X", "Y"], "name": "Merged"}))["target"] == "Merged"


def test_a_missing_size_reaches_the_next_member(reg):
    result = reg.dispatch(DIFF, {"analysis": {"structures": [s("A", 8, [m("x", "int32_t", 0), m("y", "int32_t", 4, 4)]),
                                                             point("B")]}, "first": "A", "second": "B"})
    data = ok(result)
    assert data["identical"] is True and data["matching"][0]["first"]["size"] == 4
    assert any("1 member size(s) were not supplied" in w for w in result["warnings"])
