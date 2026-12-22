"""work-list adapter tests (need a work-list checkout: see the plugin_registry fixture).

Every input is a synthetic work-list document built in this file; the only test that reads
uncontrolled system binaries is gated behind BN_ORCH_REAL_BINARIES.
"""

from __future__ import annotations

import json
import os
import sys

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import work_list as adapter
from bn_orchestrator.adapters.base import NONE, StrictValidator
from bn_orchestrator.manifest import load_fragments
from conftest import PLUGIN_ROOTS
from realbin import requires_real_binaries, system_binaries

IMAGE_BASE = 0x140000000
STAMP = "2026-01-01T00:00:00Z"
TOOL_NAMES = ["work-list.parse_list", "work-list.find_items", "work-list.merge_lists", "work-list.list_tags"]


def item(item_id, title, **fields):
    data = {"id": item_id, "title": title, "created": STAMP, "updated": STAMP}
    data.update(fields)
    return data


def document(items, **header):
    return json.dumps({"format": "work-list", "schema": 2, **header, "items": items})


ITEMS = [
    item("a1", "Check key schedule", addr=IMAGE_BASE + 0x1000, func_addr=IMAGE_BASE + 0x1000, priority="high",
         labels=["crypto"], owner="alice", notes="see 0x140001010"),
    item("b2", "Rename parser", addr=IMAGE_BASE + 0x2000, status="in_progress"),
    item("c3", "Old item", status="done", priority="low"),
    item("d4", "Unlocated", priority="critical", labels=["crypto", "net"]),
]
DOC = document(ITEMS, image_base=IMAGE_BASE)

# CSV as a spreadsheet writes it back: a guarded formula cell, ';'-joined labels, missing columns.
CSV = (
    "id,title,addr,status,priority,labels\n"
    "r1,'=SUM(A1),0x401000,todo,high,crypto;net\n"
    "r2,\"Quoted, with comma\",,done,low,\n"
)

V1 = json.dumps({"version": 1, "items": [
    {"id": "x1", "title": "Legacy", "address": "0x401000", "state": "open", "priority": 3, "tags": "crypto, net",
     "note": "old note", "timestamp": 0},
]})


@pytest.fixture
def run(plugin_registry):
    registry = plugin_registry("work-list")

    def call(name, **arguments):
        return registry.dispatch(f"work-list.{name}", arguments)

    return call


@pytest.fixture
def core(plugin_registry):
    plugin_registry("work-list")  # skips (or fails on CI) without a checkout
    manager = plugins.PluginManager(PLUGIN_ROOTS)
    return lambda module: manager.import_core("work-list", "work_list", module)


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def error(result, code="invalid_input"):
    assert result["ok"] is False and result["data"] is None
    assert result["error"]["code"] == code, result["error"]
    return result["error"]["message"]


# ---------------------------------------------------------------------------
# specs, manifest and constants
# ---------------------------------------------------------------------------


def test_tool_specs_are_valid():
    assert [spec.name for spec in adapter.TOOLS] == TOOL_NAMES
    for spec in adapter.TOOLS:
        assert spec.requirement == NONE and spec.bn_sources == ()
        assert spec.plugin == adapter.PLUGIN_ID and len(spec.name) <= 40
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert "path" not in spec.input_schema["properties"] and "analysis" not in spec.input_schema["properties"]
        for argument in spec.input_schema["properties"].values():
            assert argument["description"].strip()
            if argument.get("type") == "string" and "enum" not in argument:
                assert "maxLength" in argument


def test_manifest_lists_exactly_the_tools():
    fragment = {item["plugin_id"]: item for item in load_fragments()}["work-list"]
    assert fragment["package"] == adapter.PACKAGE and fragment["source"]["ref"] == "1.0.4"
    listed = [(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]]
    assert listed == [(spec.name, spec.requirement, spec.bn_sources) for spec in adapter.TOOLS]


def test_constants_agree_with_the_core(core):
    models, store, merge = core("models"), core("store"), core("merge")
    assert adapter.FIELD_NAMES == models.FIELD_NAMES
    assert adapter.STATUSES == tuple(member.value for member in models.Status)
    assert adapter.PRIORITIES == tuple(member.value for member in models.Priority)
    assert adapter.SORT_KEYS == store.SORT_KEYS
    assert adapter.MAX_QUERY_CHARS == store.MAX_SEARCH_LENGTH
    assert adapter.MERGE_FIELDS == merge.SCALAR_FIELDS + ("labels",)
    assert adapter.MAX_DOCUMENT_CHARS < core("reader").MAX_INPUT_BYTES


def test_missing_plugin_still_lists_the_tools(registry):
    arguments = {
        "work-list.parse_list": {"document": DOC},
        "work-list.find_items": {"document": DOC},
        "work-list.merge_lists": {"local_document": DOC, "remote_document": DOC},
        "work-list.list_tags": {"document": DOC},
    }
    for name in TOOL_NAMES:
        assert registry.get(name) is not None
        error(registry.dispatch(name, arguments[name]), "plugin_unavailable")


# ---------------------------------------------------------------------------
# parse_list
# ---------------------------------------------------------------------------


def test_parse_a_json_document(run):
    result = run("parse_list", document=DOC)
    data = ok(result)
    assert data["format"] == "json" and data["schema"] == 2 and data["migrated"] is False
    assert data["header"] == {"image_base": "0x140000000", "revision": None, "base_revision": None}
    assert data["revision_matches"] is None and len(data["revision"]) == 32
    assert data["columns"] is None and data["skipped"] == 0
    assert data["counts"] == {
        "items": 4, "open": 3, "located": 2,
        "by_status": {"todo": 2, "in_progress": 1, "done": 1, "wontfix": 0},
        "by_priority": {"low": 1, "medium": 1, "high": 1, "critical": 1},
    }
    first = data["items"]["items"][0]
    assert first == {
        "id": "a1", "title": "Check key schedule", "addr": "0x140001000", "func_addr": "0x140001000",
        "status": "todo", "priority": "high", "owner": "alice", "labels": ["crypto"], "notes": "see 0x140001010",
        "notes_truncated": False, "created": STAMP, "updated": STAMP,
    }
    third = data["items"]["items"][2]
    assert third["addr"] is None and third["owner"] is None and third["notes"] is None
    assert result["warnings"] == [] and result["meta"]["truncated"] is False
    assert result["meta"]["bytes_read"] == 0 and "analysis_source" not in result["meta"]


def test_parse_checks_the_exported_revision(run, core):
    exporters, lineage, store = core("exporters"), core("lineage"), core("store")
    items = store.decode_document(DOC).items
    exported = exporters.to_json(items, image_base=IMAGE_BASE, revision=lineage.revision_of(items, IMAGE_BASE),
                                 base_revision="0123abcd")
    data = ok(run("parse_list", document=exported))
    assert data["revision_matches"] is True and data["header"]["base_revision"] == "0123abcd"
    assert data["revision"] == data["header"]["revision"]
    edited = run("parse_list", document=exported.replace("Rename parser", "Rename the parser"))
    assert ok(edited)["revision_matches"] is False
    assert any("changed after the plugin exported it" in warning for warning in edited["warnings"])


def test_parse_a_spreadsheet_csv(run):
    data = ok(run("parse_list", document=CSV))
    assert data["format"] == "csv" and data["columns"] == ["id", "title", "addr", "status", "priority", "labels"]
    first, second = data["items"]["items"]
    assert first["title"] == "=SUM(A1)" and first["addr"] == "0x401000" and first["labels"] == ["crypto", "net"]
    assert second["title"] == "Quoted, with comma" and second["status"] == "done" and second["addr"] is None
    assert first["created"] is None and data["header"]["image_base"] is None
    raw = ok(run("parse_list", document=CSV, formula_guard=False))
    assert raw["items"]["items"][0]["title"] == "'=SUM(A1)"
    semicolons = ok(run("parse_list", document="id;title\nk1;Semicolon separated\n", format="csv"))
    assert semicolons["items"]["items"][0]["title"] == "Semicolon separated"


def test_parse_upgrades_schema_1(run):
    result = run("parse_list", document=V1)
    data = ok(result)
    assert data["schema"] == 1 and data["migrated"] is True
    legacy = data["items"]["items"][0]
    assert legacy["addr"] == "0x401000" and legacy["priority"] == "high" and legacy["labels"] == ["crypto", "net"]
    assert legacy["notes"] == "old note" and legacy["created"] == "1970-01-01T00:00:00Z"
    assert any("old schema 1" in warning for warning in result["warnings"])


def test_parse_pages_the_items(run):
    result = run("parse_list", document=DOC, offset=1, limit=2)
    page = ok(result)["items"]
    assert [entry["id"] for entry in page["items"]] == ["b2", "c3"]
    assert page["total"] == 4 and page["next_offset"] == 3 and result["meta"]["truncated"] is True


def test_parse_lenient_and_strict(run):
    bad = document([ITEMS[0], {"id": "bad id!", "title": "x"}, item("z9", "Kept", extra=1)])
    lenient = run("parse_list", document=bad)
    data = ok(lenient)
    assert data["skipped"] == 1 and [entry["id"] for entry in data["items"]["items"]] == ["a1", "z9"]
    assert any("item 2 skipped" in warning for warning in lenient["warnings"])
    assert any("ignored unknown fields" in warning for warning in lenient["warnings"])
    message = error(run("parse_list", document=bad, strict=True))
    assert message.startswith("the document is not a readable Work List JSON document: item 2:")


def test_parse_empty_documents(run):
    assert "no header row" in error(run("parse_list", document=""))
    assert "no header row" in error(run("parse_list", document="\n\n"))
    assert "no header row" in error(run("parse_list", document="   \n  \n"))  # whitespace-only lines: no header row
    assert "invalid JSON" in error(run("parse_list", document="", format="json"))
    empty = run("parse_list", document=document([]))
    assert ok(empty)["counts"]["items"] == 0 and ok(empty)["items"]["items"] == []
    assert "the document holds no work items" in empty["warnings"]


def test_parse_truncated_documents(run):
    assert "invalid JSON" in error(run("parse_list", document=DOC[: len(DOC) // 2]))
    assert "unterminated quoted field" in error(run("parse_list", document='id,title\nq1,"never closed\n'))
    details = run("parse_list", document=DOC[:-3])["error"]["details"]
    assert details == {"document": "document", "format": "json"}


@pytest.mark.parametrize(
    "text, fragment",
    [
        ("MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00PE\x00\x00", "has no 'id' column"),
        ("\x00\x01\x02\xfe\xff garbage, more garbage\n", "has no 'id' column"),
        ('{"format": "something-else", "schema": 2, "items": []}', "not 'work-list'"),
        ('{"format": "work-list", "schema": 99, "items": []}', "newer than the supported schema"),
        ('{"format": "work-list", "items": []}', "no schema version"),
        ('{"format": "work-list", "schema": 2, "items": {}}', "'items' must be a list"),
        ("[1, 2, 3]", "has no 'id' column"),
        ('{"a": 1, "a": 2}', "duplicate JSON key"),
        ("[" * 100 + "]" * 100, "has no 'id' column"),
        ("{" + '"a":' * 50 + "1" + "}", "invalid JSON"),
    ],
)
def test_parse_refuses_garbage(run, text, fragment):
    assert fragment in error(run("parse_list", document=text))


def test_parse_refuses_deep_json(run):
    deep = '{"format": "work-list", "schema": 2, "items": ' + "[" * 40 + "]" * 40 + "}"
    assert "nesting is deeper" in error(run("parse_list", document=deep))


def test_parse_cuts_long_notes(run):
    result = run("parse_list", document=document([item("n1", "Long notes", notes="x" * 5000)]))
    entry = ok(result)["items"]["items"][0]
    assert entry["notes_truncated"] is True and len(entry["notes"]) == adapter.MAX_NOTES_CHARS
    assert result["meta"]["truncated"] is True
    assert any("notes longer than" in warning for warning in result["warnings"])


def test_schema_bounds_the_arguments(run):
    assert "additional" in error(run("parse_list", document=DOC, unknown=1)).lower()
    assert "$.limit" in error(run("parse_list", document=DOC, limit=501))
    too_long = "x" * (adapter.MAX_DOCUMENT_CHARS + 1)
    assert "$.document" in error(run("parse_list", document=too_long))
    assert "$.format" in error(run("parse_list", document=DOC, format="xml"))
    for name, arguments in (
        ("parse_list", {"document": DOC}),
        ("find_items", {"document": DOC}),
        ("list_tags", {"document": DOC}),
        ("merge_lists", {"local_document": DOC, "remote_document": DOC}),
    ):
        # An offset beyond the integers JSON represents exactly is refused up front (it is echoed in the page).
        assert "$.offset" in error(run(name, offset=2**53, **arguments))
        page = ok(run(name, offset=2**53 - 1, **arguments))
        assert next(value for value in page.values() if isinstance(value, dict) and "offset" in value)["items"] == []


# ---------------------------------------------------------------------------
# find_items
# ---------------------------------------------------------------------------


def test_find_with_criteria_and_default_sort(run):
    data = ok(run("find_items", document=DOC, query="status:open priority:high+"))
    assert [entry["id"] for entry in data["matches"]["items"]] == ["d4", "a1"]  # status, then -priority
    assert data["criteria"] == {
        "statuses": ["todo", "in_progress"], "priorities": ["high", "critical"], "owner": None,
        "unassigned": False, "labels": None, "words": None,
    }
    assert data["sort"] == ["status", "-priority", "addr"] and data["searched"] == 4
    everything = ok(run("find_items", document=DOC))
    assert [entry["id"] for entry in everything["matches"]["items"]] == ["d4", "a1", "b2", "c3"]


def test_find_by_words_owner_and_labels(run):
    data = ok(run("find_items", document=DOC, query='label:crypto owner:alice "key schedule"'))
    assert [entry["id"] for entry in data["matches"]["items"]] == ["a1"]
    assert data["criteria"]["owner"] == "alice" and data["criteria"]["labels"] == ["crypto"]
    assert data["criteria"]["words"] == ["key", "schedule"]
    unassigned = ok(run("find_items", document=DOC, query="owner:-", sort=["-title"]))
    assert [entry["id"] for entry in unassigned["matches"]["items"]] == ["d4", "b2", "c3"]
    assert unassigned["criteria"]["unassigned"] is True and unassigned["criteria"]["owner"] is None
    by_address = ok(run("find_items", document=DOC, query="0x140001000"))
    assert [entry["id"] for entry in by_address["matches"]["items"]] == ["a1"]


def test_find_reports_no_match_and_pages(run):
    result = run("find_items", document=DOC, query="nothing-matches-this")
    assert ok(result)["matches"]["total"] == 0
    assert "no item of the document matches the query" in result["warnings"]
    paged = run("find_items", document=DOC, limit=1, offset=3)
    assert ok(paged)["matches"]["items"][0]["id"] == "c3" and paged["meta"]["truncated"] is True


def test_find_refuses_function_criteria_and_bad_queries(run):
    assert "Binary Ninja function names" in error(run("find_items", document=DOC, query="fn:DecryptBlob"))
    assert "unknown status" in error(run("find_items", document=DOC, query="status:bogus"))
    assert "unterminated quote" in error(run("find_items", document=DOC, query='label:"open'))
    assert "$.sort[0]" in error(run("find_items", document=DOC, sort=["colour"]))
    assert "not a readable" in error(run("find_items", document="{broken"))


# ---------------------------------------------------------------------------
# merge_lists
# ---------------------------------------------------------------------------

BASE = [
    item("a1", "Check key schedule", addr=IMAGE_BASE + 0x1000, func_addr=IMAGE_BASE + 0x1000, priority="high"),
    item("b2", "Rename parser", addr=IMAGE_BASE + 0x2000),
    item("c3", "Old item"),
    item("f6", "Both edit labels", labels=["one"]),
]


def edited(items, changes, drop=(), add=()):
    result = []
    for entry in items:
        if entry["id"] in drop:
            continue
        entry = dict(entry)
        entry.update(changes.get(entry["id"], {}))
        result.append(entry)
    return result + list(add)


LOCAL = edited(BASE, {"a1": {"status": "in_progress"}, "b2": {"title": "Rename the parser"},
                      "f6": {"labels": ["one", "mine"]}}, add=[item("d4", "Local new", addr=IMAGE_BASE + 0x5000)])
REMOTE = edited(BASE, {"b2": {"title": "Rename parser function", "priority": "high"},
                       "f6": {"labels": ["theirs"]}}, drop=["c3"], add=[item("e5", "Remote new", status="done")])


def merge(run, local=LOCAL, remote=REMOTE, base=BASE, **arguments):
    if base is not None:
        arguments["base_document"] = base if isinstance(base, str) else document(base, image_base=IMAGE_BASE)
    return run(
        "merge_lists",
        local_document=local if isinstance(local, str) else document(local, image_base=IMAGE_BASE),
        remote_document=remote if isinstance(remote, str) else document(remote, image_base=IMAGE_BASE),
        **arguments,
    )


def by_id(data):
    return {entry["id"]: entry for entry in data["entries"]["items"]}


def test_merge_three_way(run):
    result = merge(run)
    data = ok(result)
    assert data["summary"] == {
        "local_items": 5, "remote_items": 4, "base_items": 4, "merged_items": 5, "added": 1, "changed": 2,
        "removed": 1, "conflicts": 1, "clean": False,
    }
    assert data["base"] == {"supplied": True, "used": True, "match": "closest", "shift": "0x0"}
    assert data["image_base"] == "0x140000000"
    entries = by_id(data)
    assert list(entries) == ["b2", "c3", "f6", "e5"]  # local order, then remote additions
    b2 = entries["b2"]
    assert b2["change"] == "changed" and b2["fields"] == ["priority"]  # title conflict kept local, priority taken
    assert b2["after"]["title"] == "Rename the parser" and b2["after"]["priority"] == "high"
    assert b2["conflict"]["kind"] == "modify_modify" and b2["conflict"]["fields"] == ["title"]
    assert b2["conflict"]["resolution"] == "local" and b2["conflict"]["remote"]["title"] == "Rename parser function"
    assert b2["conflict"]["base"]["title"] == "Rename parser"
    assert entries["c3"]["change"] == "removed" and entries["c3"]["after"] is None
    assert entries["f6"]["after"]["labels"] == ["mine", "theirs"]  # label sets merge
    assert entries["e5"]["change"] == "added" and entries["e5"]["before"] is None
    assert any("1 conflict(s) were resolved automatically" in warning for warning in result["warnings"])
    merged = ok(run("parse_list", document=data["merged_document"]))
    assert merged["revision_matches"] is True and merged["header"]["base_revision"] == data["remote_revision"]
    assert merged["revision"] == data["merged_revision"] and merged["counts"]["items"] == 5


def test_merge_prefer_and_resolutions(run):
    remote_wins = by_id(ok(merge(run, prefer="remote")))["b2"]
    assert remote_wins["after"]["title"] == "Rename parser function" and remote_wins["conflict"]["resolution"] == "remote"
    per_field = merge(run, resolutions={"b2": {"title": "remote"}, "zz": "local"})
    b2 = by_id(ok(per_field))["b2"]
    assert b2["after"]["title"] == "Rename parser function"
    assert b2["conflict"]["field_resolutions"] == {"title": "remote"}
    assert any("without a conflict, which were ignored: zz" in warning for warning in per_field["warnings"])
    per_id = by_id(ok(merge(run, resolutions={"b2": "remote"})))["b2"]
    assert per_id["after"]["title"] == "Rename parser function"
    assert "$.resolutions" in error(merge(run, resolutions={"b2": {"colour": "remote"}}))
    assert "$.resolutions" in error(merge(run, resolutions={"b2": "mine"}))


def test_merge_without_a_base(run):
    result = merge(run, base=None)
    data = ok(result)
    assert data["base"] == {"supplied": False, "used": False, "match": None, "shift": None}
    assert data["summary"]["base_items"] is None and data["summary"]["removed"] == 0
    kinds = {entry["id"]: entry["conflict"]["kind"] for entry in data["entries"]["items"] if entry["conflict"]}
    assert set(kinds.values()) == {"add_add"} and "b2" in kinds
    assert any("no base document was supplied" in warning for warning in result["warnings"])


def test_merge_ignores_an_unrelated_base(run):
    result = merge(run, base=[item("q1", "Unrelated")])
    data = ok(result)
    assert data["base"] == {"supplied": True, "used": False, "match": "none", "shift": "0x0"}
    assert data["summary"]["base_items"] == 0 and data["summary"]["removed"] == 0
    assert any("not an ancestor of the remote document" in warning for warning in result["warnings"])


def test_merge_matches_the_base_by_revision(run, core):
    lineage, store = core("lineage"), core("store")
    base_items = store.decode_document(document(BASE, image_base=IMAGE_BASE)).items
    revision = lineage.revision_of(base_items, IMAGE_BASE)
    remote = document(REMOTE, image_base=IMAGE_BASE, base_revision=revision)
    assert ok(merge(run, remote=remote))["base"]["match"] == "base_revision"
    unchanged = document(BASE, image_base=IMAGE_BASE, revision=revision)
    data = ok(merge(run, remote=unchanged))
    assert data["base"]["match"] == "revision" and data["summary"]["changed"] == 0 and data["summary"]["clean"]


def test_merge_relocates_between_image_bases(run):
    other = 0x180000000
    remote = edited(BASE, {"a1": {"addr": other + 0x1000, "func_addr": other + 0x1000, "title": "Moved copy"},
                           "b2": {"addr": other + 0x2000}})
    result = merge(run, remote=document(remote, image_base=other), local=BASE)
    a1 = by_id(ok(result))["a1"]
    assert a1["after"]["addr"] == "0x140001000" and a1["after"]["title"] == "Moved copy" and a1["fields"] == ["title"]
    assert any("moved from its image base 0x180000000" in warning for warning in result["warnings"])


def test_merge_shifts_a_csv_from_the_base_it_was_exported_at(run):
    recorded = 0x180000000  # the base list was recorded before the local copy was rebased
    base = document(edited(BASE, {"a1": {"addr": recorded + 0x1000, "func_addr": recorded + 0x1000},
                                  "b2": {"addr": recorded + 0x2000}}), image_base=recorded)
    remote = (
        "id,title,addr,func_addr,status,priority,owner,labels,notes,created,updated\n"
        f"a1,Check key schedule,{recorded + 0x1000:#x},{recorded + 0x1000:#x},done,high,,,,{STAMP},{STAMP}\n"
        f"b2,Rename parser,{recorded + 0x2000:#x},,todo,medium,,,,{STAMP},{STAMP}\n"
        f"c3,Old item,,,todo,medium,,,,{STAMP},{STAMP}\n"
        f"f6,Both edit labels,,,todo,medium,,one,,{STAMP},{STAMP}\n"
    )
    result = merge(run, local=BASE, remote=remote, base=base)
    data = ok(result)
    assert data["base"]["used"] is True and data["base"]["shift"] == "-0x40000000"
    a1 = by_id(data)["a1"]
    assert a1["after"]["addr"] == "0x140001000" and a1["after"]["status"] == "done" and a1["fields"] == ["status"]
    assert any("carries no image base; its addresses were moved by -0x40000000" in w for w in result["warnings"])


def test_merge_reports_shifts_beyond_the_json_integer_range(run):
    # A CSV recorded at image base 0 merged into a copy loaded near the top of the address space: the shift
    # (about 2**64) does not fit a JSON-safe integer and must not turn the result into an internal error.
    high = 0xFFFFFFFF00000000
    base = document([item("a1", "A", addr=0x1000), item("b2", "B", addr=0x2000)], image_base=0)
    local = document([item("a1", "A", addr=high + 0x1000), item("b2", "B", addr=high + 0x2000)], image_base=high)
    remote = "id,title,addr,status\na1,A,0x1000,done\nb2,B,0x2000,todo\n"
    result = merge(run, local=local, remote=remote, base=base)
    data = ok(result)
    assert data["base"] == {"supplied": True, "used": True, "match": "closest", "shift": "0xffffffff00000000"}
    a1 = by_id(data)["a1"]
    assert a1["after"]["addr"] == "0xffffffff00001000" and a1["after"]["status"] == "done" and a1["fields"] == ["status"]
    back = merge(run, local=base, remote=remote.replace("0x1000", hex(high + 0x1000)).replace("0x2000", hex(high + 0x2000)),
                 base=local)
    assert ok(back)["base"]["shift"] == "-0xffffffff00000000"


def test_merge_completes_partial_csv_columns_and_warns(run):
    remote = (
        "id,title,addr,status\n"
        f"a1,Check key schedule,{IMAGE_BASE + 0x1100:#x},done\n"
        f"b2,Rename parser,{IMAGE_BASE + 0x2100:#x},todo\n"
        "c3,Old item,,todo\n"
        "f6,Both edit labels,,todo\n"
    )
    result = merge(run, local=BASE, remote=remote)
    data = ok(result)
    a1 = by_id(data)["a1"]
    assert a1["after"]["priority"] == "high" and a1["after"]["func_addr"] == "0x140001000"  # kept, not cleared
    assert set(a1["fields"]) == {"addr", "status"}
    warnings = " ".join(result["warnings"])
    assert "has no func_addr, priority, owner, labels, notes, created, updated column(s)" in warnings
    assert "2 item(s) moved to another address with an unchanged func_addr" in warnings
    assert "+0x100 away from its address in the base" in warnings


def test_merge_refuses_unreadable_entries(run):
    remote = "id,title\n,No id\nr1,Fine\n"
    message = error(merge(run, remote=remote))
    assert "1 entries of the remote document could not be read" in message
    local = document([*LOCAL, {"id": "x", "title": ""}], image_base=IMAGE_BASE)
    assert "entries of the local document could not be read" in error(merge(run, local=local))
    broken_base = document([*BASE, {"id": "x", "title": ""}], image_base=IMAGE_BASE)
    result = merge(run, base=broken_base)
    assert result["ok"] is True
    assert any("base document that could not be read" in warning for warning in result["warnings"])
    assert "the remote document is not a readable" in error(merge(run, remote="{oops"))
    assert "the base document is not a readable" in error(merge(run, base='"x'))


def test_merge_document_options(run, monkeypatch):
    assert ok(merge(run, include_document=False))["merged_document"] is None
    paged = merge(run, limit=1, offset=1)
    assert [entry["id"] for entry in ok(paged)["entries"]["items"]] == ["c3"] and paged["meta"]["truncated"]
    monkeypatch.setattr(adapter, "MAX_MERGED_DOCUMENT_CHARS", 100)
    result = merge(run)
    assert ok(result)["merged_document"] is None and result["meta"]["truncated"] is True
    assert any("merged_document is null" in warning for warning in result["warnings"])


SMALL_RESPONSE = 64 * 1024


@pytest.fixture
def small_run(plugin_registry):
    registry = plugin_registry("work-list", max_response_bytes=SMALL_RESPONSE)

    def call(name, **arguments):
        return registry.dispatch(f"work-list.{name}", arguments)

    return call


LONG_NOTES = [item(f"n{n:03d}", f"Long notes {n}", notes="x" * 4000) for n in range(40)]


@pytest.mark.parametrize("tool, key", [("parse_list", "items"), ("find_items", "matches")])
def test_item_pages_fit_the_response_limit(small_run, tool, key):
    # 40 items of about 4 KB each do not fit a 64 KiB response: the page ends early instead of failing whole.
    result = small_run(tool, document=document(LONG_NOTES))
    page = ok(result)[key]
    shown = [entry["id"] for entry in page["items"]]
    assert 0 < len(shown) < 40 and page["returned"] == len(shown) and page["total"] == 40
    assert page["truncated"] is True and page["next_offset"] == len(shown) and result["meta"]["truncated"] is True
    assert any(f"continue with offset={len(shown)}" in warning for warning in result["warnings"])
    rest = ok(small_run(tool, document=document(LONG_NOTES), offset=len(shown)))[key]["items"]
    assert rest and not {entry["id"] for entry in rest} & set(shown)


def test_merge_entries_and_document_fit_the_response_limit(small_run):
    base = [item(f"m{n:03d}", f"Base {n}", notes="x" * 3000) for n in range(30)]
    local = edited(base, {entry["id"]: {"title": f"Local {entry['id']}"} for entry in base})
    remote = edited(base, {entry["id"]: {"title": f"Remote {entry['id']}"} for entry in base})
    # Defaults only: 30 modify/modify conflicts of four 3 KB items each and a 90 KB merged document.
    result = merge(small_run, local=local, remote=remote, base=base)
    data = ok(result)
    page = data["entries"]
    assert data["summary"]["conflicts"] == 30 and page["total"] == 30
    assert 0 < page["returned"] < 30 and page["next_offset"] == page["returned"] and page["truncated"] is True
    assert page["items"][0]["conflict"]["remote"]["title"] == "Remote m000"
    assert data["merged_document"] is None and result["meta"]["truncated"] is True
    assert any("bytes of JSON" in warning and "merged_document is null" in warning for warning in result["warnings"])


def test_merge_translates_core_merge_errors(plugin_registry, monkeypatch):
    registry = plugin_registry("work-list")
    real_import = plugins.import_core
    real_errors = real_import("work-list", "work_list", "errors")

    class StandInMerge:
        @staticmethod
        def three_way_merge(*args, **kwargs):
            raise real_errors.MergeError("local contains the id 'a1' more than once")

    def import_core(plugin_id, pkg, module=""):
        return StandInMerge if module == "merge" else real_import(plugin_id, pkg, module)

    monkeypatch.setattr(plugins, "import_core", import_core)
    arguments = {"local_document": document(LOCAL), "remote_document": document(REMOTE)}
    result = registry.dispatch("work-list.merge_lists", arguments)
    assert result["error"] == {"code": "invalid_input",
                               "message": "the lists cannot be merged: local contains the id 'a1' more than once"}


# ---------------------------------------------------------------------------
# list_tags
# ---------------------------------------------------------------------------


def test_list_tags(run):
    shared = document([*ITEMS, item("g7", "Second at a1", addr=IMAGE_BASE + 0x1000, priority="critical")])
    data = ok(run("list_tags", document=shared))
    assert data["tag_type"] == "Work List" and data["tagged_items"] == 3 and data["open_without_address"] == 1
    assert data["addresses"]["items"] == [
        {"address": "0x140001000", "texts": ["To do, Critical: Second at a1 [g7]", "To do, High: Check key schedule [a1]"]},
        {"address": "0x140002000", "texts": ["In progress, Medium: Rename parser [b2]"]},
    ]
    paged = run("list_tags", document=shared, limit=1)
    assert ok(paged)["addresses"]["next_offset"] == 1 and paged["meta"]["truncated"] is True


def test_list_tags_cuts_an_address_too_large_for_the_response(small_run):
    # 300 open items at one address: paging over addresses cannot shrink that entry, so its texts are cut.
    crowded = [item(f"t{n:03d}", "T" * 200, addr=IMAGE_BASE + 0x1000) for n in range(300)]
    doc = document([*crowded, item("u1", "Alone", addr=IMAGE_BASE + 0x2000)])
    result = small_run("list_tags", document=doc, limit=1)
    data = ok(result)
    assert data["tagged_items"] == 301
    page = data["addresses"]
    assert [entry["address"] for entry in page["items"]] == ["0x140001000"]
    assert 0 < len(page["items"][0]["texts"]) < 300 and page["next_offset"] == 1
    assert any("tag texts at 0x140001000" in warning for warning in result["warnings"])
    assert result["meta"]["truncated"] is True
    rest = ok(small_run("list_tags", document=doc, offset=1))["addresses"]["items"]
    assert rest == [{"address": "0x140002000", "texts": ["To do, Medium: Alone [u1]"]}]
    # A smaller address after the cut one still fits the same page.
    both = ok(small_run("list_tags", document=doc))["addresses"]
    assert [len(entry["texts"]) for entry in both["items"]] == [len(page["items"][0]["texts"]), 1]


def test_list_tags_without_located_open_items(run):
    result = run("list_tags", document=CSV.replace("todo", "done"))
    assert ok(result)["addresses"]["total"] == 0
    assert any("would place no tag" in warning for warning in result["warnings"])
    assert "not a readable" in error(run("list_tags", document="", format="json"))


# ---------------------------------------------------------------------------
# real system binaries (opt-in): a work-list tool must refuse them gracefully
# ---------------------------------------------------------------------------


@requires_real_binaries
@pytest.mark.real_binaries
def test_system_binaries_are_refused_gracefully(run):
    paths = system_binaries()
    cmd = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "cmd.exe")
    if sys.platform == "win32" and os.path.isfile(cmd):
        paths.append(cmd)
    if not paths:
        pytest.skip("no system binary found on this machine")
    for path in paths:
        with open(path, "rb") as handle:
            text = handle.read(adapter.MAX_DOCUMENT_CHARS).decode("latin-1")
        for name, arguments in (
            ("parse_list", {"document": text}),
            ("parse_list", {"document": text, "format": "json"}),
            ("find_items", {"document": text, "query": "status:open"}),
            ("list_tags", {"document": text}),
            ("merge_lists", {"local_document": DOC, "remote_document": text}),
        ):
            result = run(name, **arguments)
            assert result["ok"] is False, (path, name)
            assert result["error"]["code"] == "invalid_input", (path, name, result["error"])
            assert "not a readable Work List" in result["error"]["message"]
