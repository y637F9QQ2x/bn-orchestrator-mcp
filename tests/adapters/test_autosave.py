"""autosave adapter tests (need an autosave checkout: see the plugin_registry fixture in tests/conftest.py).

The registry is built from the built-in tools and this adapter only, so the tests do not depend on which
other adapters exist.  All inputs are synthetic and built here; the tests that read real system binaries are
gated behind BN_ORCH_REAL_BINARIES.
"""

from __future__ import annotations

import importlib
import json
import os
import sqlite3
import struct
import time

import pytest

from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REQUIRE_PLUGINS, TINY_PE
from realbin import requires_real_binaries, system_binaries

from bn_orchestrator import plugins
from bn_orchestrator.adapters import autosave
from bn_orchestrator.adapters.base import StrictValidator, TOOL_NAME_PATTERN
from bn_orchestrator.builtin import builtin_tools
from bn_orchestrator.config import Config
from bn_orchestrator.manifest import load_fragments
from bn_orchestrator.registry import Registry

MAGIC = b"SQLite format 3\x00"


# ---------------------------------------------------------------------------
# fixtures
# ---------------------------------------------------------------------------

def _registry(extension_paths, allowed_roots, **options):
    plugins.configure(extension_paths)
    config = Config(extension_paths=extension_paths, allowed_roots=allowed_roots, include_timing=False, **options)
    return Registry(builtin_tools() + list(autosave.TOOLS), config)


@pytest.fixture
def autosave_registry(tmp_path):
    """A registry with the autosave plugin; skips without a checkout (fails on CI, BN_ORCH_REQUIRE_PLUGINS)."""

    def build(*extra_roots):
        manager = plugins.PluginManager(PLUGIN_ROOTS)
        if manager.package_dir("autosave") is None:
            message = "plugin checkout not found: autosave (set BN_EXTENSIONS_PATH)"
            if REQUIRE_PLUGINS:
                pytest.fail(message)
            pytest.skip(message)
        return _registry(PLUGIN_ROOTS, (FIXTURES_DIR, str(tmp_path)) + tuple(extra_roots))

    return build


def sqlite_image(
    *,
    page_size=4096,
    pages=2,
    stored_pages=None,
    change_counter=7,
    version_valid_for=None,
    write_version=1,
    read_version=1,
    reserved_space=0,
    fractions=(64, 32, 32),
    freelist_pages=0,
    schema_format=4,
    text_encoding=1,
    incremental_vacuum=0,
    application_id=0,
    sqlite_version=3045001,
    file_size=None,
):
    """A synthetic SQLite database file: a valid 100-byte header padded with zero pages."""
    stored_page_size = 1 if page_size == 65536 else page_size
    values = (
        change_counter,
        pages if stored_pages is None else stored_pages,
        0,  # first freelist trunk page
        freelist_pages,
        1,  # schema cookie
        schema_format,
        0,  # default page cache size
        0,  # largest root b-tree page
        text_encoding,
        0,  # user version
        incremental_vacuum,
        application_id,
    )
    header = MAGIC + struct.pack(">H", stored_page_size)
    header += bytes([write_version, read_version, reserved_space, *fractions])
    header += struct.pack(">12I", *values) + bytes(20)
    header += struct.pack(">II", change_counter if version_valid_for is None else version_valid_for, sqlite_version)
    assert len(header) == 100
    size = page_size * pages if file_size is None else file_size
    return (header + bytes(max(0, size - len(header))))[:size]


def write(tmp_path, name, content):
    path = tmp_path / name
    path.write_bytes(content)
    return str(path)


def verify(registry, path):
    return registry.dispatch("autosave.verify_database", {"path": path})


# ---------------------------------------------------------------------------
# ToolSpecs, manifest
# ---------------------------------------------------------------------------

EXPECTED_TOOLS = {
    "autosave.verify_database": "raw_bytes",
    "autosave.compute_retention": "none",
    "autosave.lint_settings": "none",
}


def test_toolspecs_are_valid():
    assert {spec.name: spec.requirement for spec in autosave.TOOLS} == EXPECTED_TOOLS
    for spec in autosave.TOOLS:
        assert TOOL_NAME_PATTERN.match(spec.name) and len(spec.name) <= 40
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.input_schema["additionalProperties"] is False
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) == set(spec.data_schema["properties"])
        assert spec.bn_sources == ()
        for name, schema in spec.input_schema["properties"].items():
            assert schema.get("description"), (spec.name, name)
    assert autosave.PLUGIN_ID == "autosave" and autosave.PACKAGE == plugins.KNOWN_PLUGINS["autosave"]


def test_manifest_fragment_matches_the_adapter():
    fragment = next(item for item in load_fragments() if item["plugin_id"] == "autosave")
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in autosave.TOOLS}
    assert fragment["source"] == {"repo": "y637F9QQ2x/autosave", "ref": "1.0.3"}
    path = os.path.join(os.path.dirname(autosave.__file__), "..", "manifest", "autosave.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw and json.loads(raw.decode("utf-8")) == fragment


def test_missing_plugin_still_lists_the_tools(tmp_path):
    registry = _registry((), (FIXTURES_DIR, str(tmp_path)))
    calls = {
        "autosave.verify_database": {"path": write(tmp_path, "x.bndb", sqlite_image())},
        "autosave.compute_retention": {"database_name": "a.bndb", "backups": []},
        "autosave.lint_settings": {"settings": {}},
    }
    for name, arguments in calls.items():
        assert registry.get(name) is not None
        assert registry.dispatch(name, arguments)["error"]["code"] == "plugin_unavailable", name


# ---------------------------------------------------------------------------
# autosave.verify_database
# ---------------------------------------------------------------------------

def test_verify_a_complete_synthetic_database(autosave_registry, tmp_path):
    result = verify(autosave_registry(), write(tmp_path, "sample.exe.bndb", sqlite_image(pages=3)))
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["file"] == {"name": "sample.exe.bndb", "size": 3 * 4096}
    assert data["complete"] is True and data["problems"] == []
    assert data["pages"] == {"whole": 3, "remainder_bytes": 0, "described": 3}
    header = data["header"]
    assert header["page_size"] == 4096 and header["page_count"] == 3 and header["page_count_valid"] is True
    assert header["expected_size"] == 3 * 4096 and header["journal_mode"] == "rollback"
    assert header["text_encoding"] == "utf_8" and header["sqlite_version_text"] == "3.45.1"
    assert header["application_id"] == "0x0" and header["incremental_vacuum"] is False
    assert header["usable_size"] == 4096 and header["schema_format"] == 4
    assert result["warnings"] == []
    assert result["meta"]["bytes_read"] == 3 * 4096 and result["meta"]["truncated"] is False


def test_verify_a_database_written_by_sqlite(autosave_registry, tmp_path):
    path = str(tmp_path / "real.bndb")
    connection = sqlite3.connect(path)
    try:
        connection.execute("CREATE TABLE snapshot (id INTEGER PRIMARY KEY, data BLOB)")
        connection.execute("INSERT INTO snapshot (data) VALUES (?)", (bytes(5000),))
        connection.commit()
    finally:
        connection.close()
    result = verify(autosave_registry(), path)
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["complete"] is True and data["pages"]["remainder_bytes"] == 0
    assert data["header"]["page_count_valid"] is True
    assert data["header"]["sqlite_version_text"] is not None
    assert data["file"]["size"] == data["header"]["expected_size"]


def test_verify_reports_a_truncated_copy(autosave_registry, tmp_path):
    content = sqlite_image(pages=4, file_size=2 * 4096 + 100)  # header says 4 pages; 2 pages and a bit are there
    data = verify(autosave_registry(), write(tmp_path, "cut.bndb", content))["data"]
    assert data["complete"] is False
    assert data["problems"] == [
        "its size (8292 bytes) is not a whole number of 4096-byte pages",
        "it is 8292 bytes long, but its header describes 16384 bytes",
    ]
    assert data["pages"] == {"whole": 2, "remainder_bytes": 100, "described": 4}


def test_verify_whole_pages_missing(autosave_registry, tmp_path):
    data = verify(autosave_registry(), write(tmp_path, "short.bndb", sqlite_image(pages=5, file_size=4096)))["data"]
    assert data["complete"] is False
    assert data["problems"] == ["it is 4096 bytes long, but its header describes 20480 bytes"]


def test_verify_warnings(autosave_registry, tmp_path):
    registry = autosave_registry()
    invalid_count = sqlite_image(change_counter=5, version_valid_for=4)  # page count not trusted by SQLite
    result = verify(registry, write(tmp_path, "old.bndb", invalid_count))
    assert result["data"]["complete"] is True and result["data"]["header"]["expected_size"] is None
    assert result["data"]["pages"]["described"] is None
    assert any("could not be checked" in item for item in result["warnings"])

    longer = sqlite_image(pages=3, stored_pages=2)
    result = verify(registry, write(tmp_path, "long.bndb", longer))
    assert result["data"]["complete"] is True
    assert any("4096 bytes longer than its header describes" in item for item in result["warnings"])

    wal = sqlite_image(write_version=2, read_version=2, freelist_pages=2)
    result = verify(registry, write(tmp_path, "wal.bndb", wal))
    assert result["data"]["header"]["journal_mode"] == "wal"
    assert any("write-ahead logging" in item for item in result["warnings"])
    assert any("free pages" in item for item in result["warnings"])


def test_verify_decodes_header_variants(autosave_registry, tmp_path):
    content = sqlite_image(page_size=65536, pages=1, text_encoding=3, incremental_vacuum=1,
                           application_id=0x0F1E2D3C, sqlite_version=0, reserved_space=32)
    data = verify(autosave_registry(), write(tmp_path, "big.bndb", content))["data"]
    header = data["header"]
    assert header["page_size"] == 65536 and header["usable_size"] == 65536 - 32
    assert header["text_encoding"] == "utf_16be" and header["incremental_vacuum"] is True
    assert header["application_id"] == "0xf1e2d3c" and header["sqlite_version_text"] is None
    content = sqlite_image(text_encoding=0)
    assert verify(autosave_registry(), write(tmp_path, "new.bndb", content))["data"]["header"]["text_encoding"] is None


@pytest.mark.parametrize(
    "content, fragment",
    [
        (MAGIC + bytes(20), "a database header has 100 bytes, got 36"),
        (MAGIC[:10], "ends after 10 bytes, inside the SQLite magic string"),
        (sqlite_image(page_size=1000), "page size 1000 is not a power of two"),
        (sqlite_image(fractions=(64, 32, 33)), "payload fractions must be 64, 32 and 32"),
        (sqlite_image(read_version=3), "read version 3 is newer than SQLite 3 can read"),
        (sqlite_image(schema_format=5), "unsupported schema format 5"),
        (sqlite_image(page_size=512, reserved_space=40), "usable page size 472 is below 480"),
    ],
)
def test_verify_damaged_databases(autosave_registry, tmp_path, content, fragment):
    result = verify(autosave_registry(), write(tmp_path, "damaged.bndb", content))
    assert result["ok"] is False and result["data"] is None
    assert result["error"]["code"] == "analysis_failed"
    assert fragment in result["error"]["message"]


@pytest.mark.parametrize(
    "name, content, fmt",
    [
        ("empty.bndb", b"", "empty"),
        ("garbage.bin", bytes(range(256)) * 4, "raw"),
        ("x.elf", b"\x7fELF" + bytes(60), "elf"),
        ("text.bndb", b"SQLite format 2\x00" + bytes(200), "raw"),
    ],
)
def test_verify_refuses_other_formats(autosave_registry, tmp_path, name, content, fmt):
    result = verify(autosave_registry(), write(tmp_path, name, content))
    assert result["error"]["code"] == "unsupported_binary"
    assert result["error"]["details"] == {"format": fmt}


def test_verify_refuses_a_pe_image(autosave_registry):
    result = verify(autosave_registry(), TINY_PE)
    assert result["error"]["code"] == "unsupported_binary"
    assert "is not an SQLite database" in result["error"]["message"]
    assert result["meta"]["inputs"][0]["format"] == "pe"


def test_verify_path_errors(autosave_registry, tmp_path):
    registry = autosave_registry()
    assert verify(registry, str(tmp_path / "missing.bndb"))["error"]["code"] == "file_not_found"
    assert registry.dispatch("autosave.verify_database", {})["error"]["code"] == "invalid_input"


# ---------------------------------------------------------------------------
# autosave.compute_retention
# ---------------------------------------------------------------------------

def backup(stamp, size=1000, stem="sample.exe", ext=".bndb"):
    return {"name": f"{stem}.{stamp}{ext}", "size": size}


def hourly_backups(days=(21, 22, 23), hours=range(10, 16), size=1000):
    return [backup(f"202611{day:02d}T{hour:02d}0000.000Z", size) for day in days for hour in hours]


def retention(registry, **arguments):
    arguments.setdefault("database_name", "sample.exe.bndb")
    return registry.dispatch("autosave.compute_retention", arguments)


def names(items):
    return [item["name"] for item in items]


def test_retention_with_the_plugin_tiers(autosave_registry):
    result = retention(autosave_registry(), backups=hourly_backups(), max_backups=3, keep_hourly=2, keep_daily=2)
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert names(data["keep"]) == [
        "sample.exe.20261123T150000.000Z.bndb",
        "sample.exe.20261123T140000.000Z.bndb",
        "sample.exe.20261123T130000.000Z.bndb",
        "sample.exe.20261122T150000.000Z.bndb",  # the newest backup of the previous day
    ]
    assert names(data["delete"])[0] == "sample.exe.20261121T100000.000Z.bndb"  # oldest first
    assert len(data["delete"]) == 14 and data["ignored"] == []
    assert data["matched"] == {"count": 18, "total_bytes": 18000, "kept": 4, "kept_bytes": 4000,
                               "deleted": 14, "deleted_bytes": 14000}
    newest = data["keep"][0]
    assert newest["protected"] is True and newest["timestamp"] == 1795446000
    assert newest["timestamp_ms"] == 1795446000000 and newest["time"] == "20261123T150000.000Z"
    assert data["policy"] == {"max_backups": 3, "keep_hourly": 2, "keep_daily": 2,
                              "max_total_bytes": 2048 * 1024 * 1024, "day_offset": 0, "now": None}
    assert data["history"].startswith("the newest 3 backups, one per hour for 2 hours")
    assert data["naming"] == "{stem}.{timestamp}{ext}"
    assert result["warnings"] == [] and result["meta"]["truncated"] is False


def test_retention_defaults_are_the_plugins(autosave_registry):
    data = retention(autosave_registry(), backups=hourly_backups())["data"]
    assert data["policy"] == {"max_backups": 10, "keep_hourly": 24, "keep_daily": 7,
                              "max_total_bytes": 2048 * 1024 * 1024, "day_offset": 0, "now": None}
    # The 10 newest (2026-11-23 10:00-15:00 and 2026-11-22 12:00-15:00), the hourly tier adds nothing older
    # than 24 hours, and the daily tier adds the newest backup of 2026-11-21.
    assert data["matched"]["kept"] == 11
    assert names(data["keep"])[-1] == "sample.exe.20261121T150000.000Z.bndb"


def test_retention_size_limit_and_protection(autosave_registry):
    registry = autosave_registry()
    big = hourly_backups(days=(23,), size=600 * 1024)
    data = retention(registry, backups=big, max_backups=6, keep_hourly=0, keep_daily=0, max_backup_mib=1)["data"]
    assert names(data["keep"]) == ["sample.exe.20261123T150000.000Z.bndb"]  # a second one would exceed 1 MiB

    protected = "sample.exe.20261123T100000.000Z.bndb"
    data = retention(registry, backups=big, max_backups=2, keep_hourly=0, keep_daily=0, max_backup_mib=0,
                     protect=[protected], protect_newest=False)["data"]
    assert names(data["keep"]) == ["sample.exe.20261123T150000.000Z.bndb", protected]
    assert [item["protected"] for item in data["keep"]] == [False, True]
    assert data["policy"]["max_total_bytes"] is None


def test_retention_ignores_unrelated_names(autosave_registry):
    supplied = hourly_backups(days=(23,), hours=(10, 11)) + [
        {"name": "notes.txt", "size": 5},
        backup("20261123T100000.000Z", stem="other.exe"),  # another database's backup
        {"name": ".autosave-1234.tmp", "size": 7},  # a temporary file of the plugin
        {"name": "sample.exe.20261399T100000.000Z.bndb", "size": 9},  # not a real date
    ]
    result = retention(autosave_registry(), backups=supplied)
    data = result["data"]
    assert data["matched"]["count"] == 2
    assert data["ignored"] == ["notes.txt", "other.exe.20261123T100000.000Z.bndb", ".autosave-1234.tmp",
                               "sample.exe.20261399T100000.000Z.bndb"]
    assert any("4 supplied name(s) are not backups" in item for item in result["warnings"])


def test_retention_custom_naming_and_day_offset(autosave_registry):
    supplied = [
        {"name": "bk_20261123T230000.000Z_sample.exe", "size": 1},
        {"name": "bk_20261123T220000.000Z_sample.exe", "size": 1},
        {"name": "bk_20261122T230000.000Z_sample.exe", "size": 1},
    ]
    arguments = dict(backups=supplied, naming="bk_{timestamp}_{stem}", max_backups=1, keep_hourly=0, keep_daily=2)
    registry = autosave_registry()
    utc = retention(registry, **arguments)["data"]
    assert names(utc["keep"]) == ["bk_20261123T230000.000Z_sample.exe", "bk_20261122T230000.000Z_sample.exe"]
    assert utc["naming"] == "bk_{timestamp}_{stem}"
    # Days starting at midnight in UTC+1: 23:00Z on the 23rd is already the 24th, while 22:00Z on the 23rd
    # and 23:00Z on the 22nd both fall on the 23rd, whose newest backup is then 22:00Z on the 23rd.
    shifted = retention(registry, day_offset=3600, **arguments)["data"]
    assert names(shifted["keep"]) == ["bk_20261123T230000.000Z_sample.exe", "bk_20261123T220000.000Z_sample.exe"]
    assert shifted["policy"]["day_offset"] == 3600


def test_retention_empty_input(autosave_registry):
    result = retention(autosave_registry(), backups=[])
    assert result["ok"] is True
    assert result["data"]["keep"] == [] and result["data"]["delete"] == [] and result["data"]["matched"]["count"] == 0
    assert any("nothing would be kept or deleted" in item for item in result["warnings"])


def test_retention_duplicates_and_unknown_protected_names(autosave_registry):
    supplied = hourly_backups(days=(23,), hours=(10,)) + [backup("20261123T100000.000Z", size=5000)]
    result = retention(autosave_registry(), backups=supplied, protect=[f"x{i}" for i in range(7)])
    assert result["data"]["matched"]["count"] == 1 and result["data"]["keep"][0]["size"] == 5000
    assert any("listed more than once" in item for item in result["warnings"])
    assert any("7 protected name(s)" in item and item.endswith(" ...") for item in result["warnings"])
    result = retention(autosave_registry(), backups=supplied, protect=["x"])
    assert any(item.endswith("were ignored: x") for item in result["warnings"])


def test_retention_pages_kept_and_deleted_backups(autosave_registry):
    registry = autosave_registry()
    supplied = hourly_backups()  # 18 backups
    arguments = dict(backups=supplied, max_backups=5, keep_hourly=0, keep_daily=0, max_backup_mib=0)
    whole = retention(registry, limit=5000, **arguments)
    assert whole["meta"]["truncated"] is False
    assert whole["data"]["pages"] == {
        "keep": {"total": 5, "offset": 0, "returned": 5, "next_offset": None},
        "delete": {"total": 13, "offset": 0, "returned": 13, "next_offset": None},
    }
    first = retention(registry, limit=4, **arguments)
    assert first["ok"] is True and first["meta"]["truncated"] is True
    assert first["data"]["pages"]["keep"] == {"total": 5, "offset": 0, "returned": 4, "next_offset": 4}
    assert first["data"]["pages"]["delete"] == {"total": 13, "offset": 0, "returned": 4, "next_offset": 4}
    assert first["data"]["matched"]["kept"] == 5 and first["data"]["matched"]["deleted"] == 13  # totals are whole
    assert any("offset=next_offset" in item for item in first["warnings"])
    second = retention(registry, offset=4, limit=4, **arguments)
    assert names(first["data"]["keep"]) + names(second["data"]["keep"]) == names(whole["data"]["keep"])
    assert names(second["data"]["delete"]) == names(whole["data"]["delete"])[4:8]
    assert second["data"]["pages"]["keep"]["next_offset"] is None
    beyond = retention(registry, offset=100, **arguments)
    assert beyond["data"]["keep"] == [] and beyond["data"]["delete"] == [] and beyond["meta"]["truncated"] is True


def test_retention_caps_the_ignored_names(autosave_registry):
    supplied = [{"name": f"unrelated-{index}.txt", "size": 1} for index in range(autosave.MAX_IGNORED_SHOWN + 25)]
    result = retention(autosave_registry(), backups=supplied)
    data = result["data"]
    assert len(data["ignored"]) == autosave.MAX_IGNORED_SHOWN and data["ignored"][0] == "unrelated-0.txt"
    assert data["ignored_count"] == autosave.MAX_IGNORED_SHOWN + 25
    assert result["meta"]["truncated"] is True
    assert any(f"first {autosave.MAX_IGNORED_SHOWN} of {autosave.MAX_IGNORED_SHOWN + 25}" in item
               for item in result["warnings"])


def test_retention_largest_input_stays_within_the_response_limit(autosave_registry):
    stem = "漢" * 40  # 120 UTF-8 bytes: the longest stem the core puts into a backup name
    supplied = [backup(f"2026{month:02d}{day:02d}T{hour:02d}{minute:02d}00.000Z", stem=stem)
                for month in range(1, 13) for day in range(1, 8) for hour in range(0, 24, 4) for minute in range(0, 60, 6)]
    supplied = supplied[: autosave.MAX_BACKUPS - 200]
    supplied += [{"name": "漢" * 250 + f"{index:05d}", "size": 1} for index in range(200)]
    assert len(supplied) == autosave.MAX_BACKUPS
    result = retention(autosave_registry(), database_name=stem + ".bndb", backups=supplied)
    assert result["ok"] is True, result["error"]
    assert result["meta"]["truncated"] is True
    assert result["data"]["pages"]["delete"]["returned"] == autosave.DEFAULT_RETENTION_LIMIT
    assert result["data"]["ignored_count"] == 200 and len(result["data"]["ignored"]) == autosave.MAX_IGNORED_SHOWN
    assert len(json.dumps(result, ensure_ascii=False).encode("utf-8")) < 1024 * 1024


def test_retention_pages_are_shortened_to_the_response_limit(autosave_registry):
    autosave_registry()  # skips without a checkout
    limit = 64 * 1024  # the lowest response limit the server accepts
    registry = _registry(PLUGIN_ROOTS, (FIXTURES_DIR,), max_response_bytes=limit)
    stamps = [f"202611{day:02d}T{hour:02d}{minute:02d}00.000Z"
              for day in range(1, 22) for hour in range(24) for minute in (0, 30)]
    supplied = [backup(stamp) for stamp in stamps[:1000]]
    arguments = dict(backups=supplied, max_backups=500, keep_hourly=0, keep_daily=0, max_backup_mib=0)
    result = retention(registry, **arguments)  # 500 kept and 500 deleted at the default limit: over 64 KiB
    assert result["ok"] is True, result["error"]
    assert result["meta"]["truncated"] is True
    assert len(json.dumps(result, ensure_ascii=False).encode("utf-8")) <= limit
    pages = result["data"]["pages"]
    assert 0 < pages["keep"]["returned"] < 500 and 0 < pages["delete"]["returned"] < 500
    assert pages["keep"]["next_offset"] == pages["keep"]["returned"]
    assert pages["delete"]["next_offset"] == pages["delete"]["returned"]
    assert len(result["data"]["keep"]) == pages["keep"]["returned"]
    assert result["data"]["matched"]["kept"] == 500 and result["data"]["matched"]["deleted"] == 500
    assert any("response size limit" in item for item in result["warnings"])
    # The pages are shortened together: both lists return the same count and share one next_offset.
    assert pages["keep"]["returned"] == pages["delete"]["returned"]
    # Paging with next_offset walks the whole kept AND deleted lists in order, with no gap at a boundary.
    whole = retention(autosave_registry(), limit=500, **arguments)["data"]
    kept, deleted, offset = [], [], 0
    while offset is not None:
        page = retention(registry, offset=offset, **arguments)
        assert page["ok"] is True, page["error"]
        assert len(json.dumps(page, ensure_ascii=False).encode("utf-8")) <= limit
        info = page["data"]["pages"]
        assert info["keep"]["returned"] == info["delete"]["returned"]
        assert info["keep"]["next_offset"] == info["delete"]["next_offset"]
        kept += names(page["data"]["keep"])
        deleted += names(page["data"]["delete"])
        offset = info["keep"]["next_offset"]
    assert kept == names(whole["keep"])
    assert deleted == names(whole["delete"])


class _Checks:
    def check(self):
        pass


def test_budgeted_pages_take_both_lists_index_by_index():
    describe = lambda name: {"name": name}  # noqa: E731
    item = autosave._json_size({"name": "k0"}) + 1  # every name below has the same length
    keep = [f"k{index}" for index in range(3)]
    delete = [f"d{index}" for index in range(8)]
    # Room for two and a half pairs: the third pair is left out whole, not split.
    kept, deleted, shortened = autosave._budgeted_pages(keep, delete, describe, 5 * item, _Checks())
    assert names(kept) == ["k0", "k1"] and names(deleted) == ["d0", "d1"] and shortened is True
    # Once keep runs out, delete goes on alone up to the budget.
    kept, deleted, shortened = autosave._budgeted_pages(keep, delete, describe, 8 * item, _Checks())
    assert names(kept) == keep and names(deleted) == ["d0", "d1", "d2", "d3", "d4"] and shortened is True
    # Everything fits.
    kept, deleted, shortened = autosave._budgeted_pages(keep, delete, describe, 11 * item, _Checks())
    assert names(kept) == keep and names(deleted) == delete and shortened is False
    # A budget too small for anything still returns the first item of each non-empty list.
    kept, deleted, shortened = autosave._budgeted_pages(keep, delete, describe, 0, _Checks())
    assert names(kept) == ["k0"] and names(deleted) == ["d0"] and shortened is True
    kept, deleted, shortened = autosave._budgeted_pages([], delete, describe, 0, _Checks())
    assert kept == [] and names(deleted) == ["d0"] and shortened is True
    assert autosave._budgeted_pages([], [], describe, 0, _Checks()) == ([], [], False)


def test_retention_rejects_sizes_whose_total_is_not_json_safe(autosave_registry):
    registry = autosave_registry()
    huge = [backup("20261129T173045.123Z", size=autosave.MAX_SIZE),
            backup("20261129T173046.123Z", size=autosave.MAX_SIZE)]
    result = retention(registry, backups=huge, max_backup_mib=0)
    assert result["ok"] is False and result["error"]["code"] == "invalid_input"
    assert "add up to" in result["error"]["message"]
    # Deleted sizes count as well.
    result = retention(registry, backups=huge + [backup("20261129T173047.123Z", size=1)], max_backups=1,
                       keep_hourly=0, keep_daily=0, max_backup_mib=0, protect_newest=False)
    assert result["error"]["code"] == "invalid_input"
    # A total of exactly MAX_SIZE is still reported.
    fits = [backup("20261129T173045.123Z", size=autosave.MAX_SIZE - 1), backup("20261129T173046.123Z", size=1)]
    data = retention(registry, backups=fits, max_backup_mib=0)["data"]
    assert data["matched"]["total_bytes"] == autosave.MAX_SIZE


def test_retention_matches_the_plugins_prune_path(autosave_registry, tmp_path):
    """The plan equals storage.rotation.list_backups + RetentionPolicy.plan over a real folder, as prune_backups
    runs it (the storage package is outside the core: the test imports it next to the core the server loaded)."""
    registry = autosave_registry()
    core = plugins.import_core("autosave", "autosave")
    rotation = importlib.import_module(core.__name__.rsplit(".", 1)[0] + ".storage.rotation")
    config_module = plugins.import_core("autosave", "autosave", "config")
    folder = tmp_path / "backups"
    folder.mkdir()
    supplied = []
    for index, item in enumerate(hourly_backups(days=(20, 21, 22, 23), hours=range(0, 24, 3))):
        item = dict(item, size=(index % 7 + 1) * 1024 * 1024)
        with open(folder / item["name"], "wb") as handle:
            handle.truncate(item["size"])
        supplied.append(item)
    for extra in ("notes.txt", "other.exe.20261123T000000.000Z.bndb"):
        (folder / extra).write_bytes(b"")
        supplied.append({"name": extra, "size": 0})
    settings = {"maxBackups": 4, "keepHourly": 9, "keepDaily": 3, "maxBackupSizeMiB": 40}
    config, _ = config_module.coerce_config(settings)
    for day_offset in (0, 3600, -18000):
        found = rotation.list_backups(str(folder), "sample.exe.bndb", config.naming)
        protect = (found[-1].path, found[3].path)  # the new backup and the baseline, as the plugin passes them
        for now in (None, found[-1].timestamp, found[-1].timestamp - 5 * 86_400):  # the last: the clock went back
            plan = config.retention_policy(day_offset).plan(found, protect, now=now)
            extra = {} if now is None else {"now": int(now)}
            data = retention(registry, backups=supplied, day_offset=day_offset,
                             protect=[os.path.basename(found[3].path)], max_backups=4, keep_hourly=9, keep_daily=3,
                             max_backup_mib=40, **extra)["data"]
            assert names(data["keep"]) == [os.path.basename(item.path) for item in plan.keep]
            assert names(data["delete"]) == [os.path.basename(item.path) for item in plan.delete]
            assert data["ignored"] == ["notes.txt", "other.exe.20261123T000000.000Z.bndb"]
            assert data["policy"]["now"] == (None if now is None else int(now))
        skewed = config.retention_policy(day_offset).plan(found, protect, now=found[-1].timestamp - 5 * 86_400)
        assert skewed.keep != config.retention_policy(day_offset).plan(found, protect).keep  # now matters here


def test_database_names_with_a_colon_split_the_same_on_every_platform(autosave_registry):
    registry = autosave_registry()
    supplied = [backup("20261123T100000.000Z", stem="a:b"), backup("20261123T100000.000Z", stem="b")]
    data = retention(registry, database_name="a:b.bndb", backups=supplied)["data"]
    assert names(data["keep"]) == ["a:b.20261123T100000.000Z.bndb"]
    assert data["ignored"] == ["b.20261123T100000.000Z.bndb"]
    data = lint(registry, {}, database_name="a:b.bndb", now=0)["data"]
    assert data["example_backup_name"] == "a:b.19700101T000000.000Z.bndb"


@pytest.mark.parametrize(
    "tool, arguments, fragment",
    [
        ("autosave.compute_retention", {"database_name": "\ud800.bndb", "backups": []}, "database_name contains"),
        ("autosave.compute_retention", {"database_name": "a.bndb", "backups": [], "protect": ["ok", "x\udfff"]},
         "protect[1] contains"),
        ("autosave.lint_settings", {"settings": {}, "database_name": "\udc80.bndb"}, "database_name contains"),
    ],
)
def test_unpaired_surrogates_are_rejected(autosave_registry, tool, arguments, fragment):
    result = autosave_registry().dispatch(tool, arguments)
    assert result["ok"] is False and result["error"]["code"] == "invalid_input"
    assert fragment in result["error"]["message"]
    json.dumps(result, ensure_ascii=False).encode("utf-8")  # the envelope is valid UTF-8 JSON


def test_unpaired_surrogates_in_echoed_names_are_replaced(autosave_registry):
    result = retention(autosave_registry(), backups=[{"name": "x\ud800", "size": 1}])
    assert result["ok"] is True and result["data"]["ignored"] == ["x�"]
    json.dumps(result, ensure_ascii=False).encode("utf-8")


@pytest.mark.parametrize(
    "arguments, fragment",
    [
        ({"naming": "{stem}"}, "exactly one {timestamp}"),
        ({"offset": -1}, "$.offset"),
        ({"limit": 0}, "$.limit"),
        ({"limit": autosave.MAX_RETENTION_LIMIT + 1}, "$.limit"),
        ({"naming": "{stem}.{timestamp}/{ext}"}, "not allowed in file names"),
        ({"database_name": "dir/sample.bndb"}, "path separator"),
        ({"database_name": "CON.bndb"}, "reserved device name"),
        ({"database_name": "trailing."}, "ends with a dot"),
        ({"max_backups": 0}, "$.max_backups"),
        ({"backups": [{"name": "a", "size": -1}]}, "$.backups[0].size"),
        ({"backups": [{"name": "a"}]}, "$.backups[0]"),
        ({"day_offset": 90000}, "$.day_offset"),
    ],
)
def test_retention_invalid_input(autosave_registry, arguments, fragment):
    arguments = dict(arguments)
    arguments.setdefault("backups", hourly_backups(days=(23,)))
    result = retention(autosave_registry(), **arguments)
    assert result["error"]["code"] == "invalid_input"
    assert fragment in result["error"]["message"]


# ---------------------------------------------------------------------------
# autosave.lint_settings
# ---------------------------------------------------------------------------

def lint(registry, settings, **arguments):
    arguments.setdefault("now", 1_700_000_000)
    return registry.dispatch("autosave.lint_settings", dict(arguments, settings=settings))


def test_lint_defaults(autosave_registry):
    result = lint(autosave_registry(), {})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["valid"] is True and data["corrections"] == [] and data["unknown_keys"] == []
    assert data["settings"]["autosave.intervalSeconds"] == 300 and len(data["settings"]) == 14
    assert {item["status"] for item in data["fields"]} == {"default"}
    interval = next(item for item in data["fields"] if item["key"] == "autosave.intervalSeconds")
    assert interval == {"key": "autosave.intervalSeconds", "kind": "int", "minimum": 30, "maximum": 86400,
                        "value": 300, "default": 300, "status": "default"}
    assert data["example_backup_name"] == "sample.exe.20231114T221320.000Z.bndb"
    assert data["reference_time"] == 1_700_000_000 and data["max_backup_bytes"] == 2048 * 1024 * 1024
    assert data["history"].startswith("the newest 10 backups")


def test_lint_reports_every_correction(autosave_registry):
    settings = {
        "autosave.intervalSeconds": 5,
        "enabled": "maybe",
        "autosave.maxBackups": "20",
        "keepDaily": 99999,
        "autosave.backupNaming": "{x}",
        "autosave.thoroughCheck": None,
        "autosave.maxBackupSizeMiB": 0,
        "autosave.bogus": 1,
        "other.setting": True,
    }
    result = lint(autosave_registry(), settings)
    data = result["data"]
    assert data["valid"] is False
    assert data["unknown_keys"] == ["autosave.bogus", "other.setting"]
    assert data["corrections"] == [
        "enabled: expected true or false; using true",
        "intervalSeconds: 5 is below the minimum 30; using 30",
        "backupNaming: unknown placeholder '{x}' at position 0; use {stem}, {ext} or {timestamp}; "
        "using '{stem}.{timestamp}{ext}'",
        "keepDaily: 99999 is above the maximum 3650; using 3650",
        "thoroughCheck: expected true or false; using false",
    ]
    status = {item["key"]: item["status"] for item in data["fields"]}
    assert status["autosave.intervalSeconds"] == "corrected" and status["autosave.maxBackups"] == "supplied"
    assert status["autosave.keepHourly"] == "default"
    assert data["settings"]["autosave.maxBackups"] == 20 and data["settings"]["autosave.keepDaily"] == 3650
    assert data["max_backup_bytes"] is None and "no size limit" in data["history"]
    assert any("2 setting(s) are not Autosave settings" in item for item in result["warnings"])


def test_lint_custom_naming_and_database(autosave_registry):
    settings = {"backupNaming": "{timestamp}_{stem}{ext}", "backupDirectory": "  D:/backups  "}
    data = lint(autosave_registry(), settings, database_name="malware.dll.bndb", now=0)["data"]
    assert data["valid"] is True
    assert data["example_backup_name"] == "19700101T000000.000Z_malware.dll.bndb"
    assert data["settings"]["autosave.backupDirectory"] == "D:/backups"


def test_lint_uses_the_current_time_by_default(autosave_registry):
    before = int(time.time())
    data = autosave_registry().dispatch("autosave.lint_settings", {"settings": {}})["data"]
    assert data["reference_time"] >= before - 1


@pytest.mark.parametrize(
    "settings, arguments, fragment",
    [
        ({"maxBackups": 5, "autosave.maxBackups": 6}, {}, "given twice"),
        ({}, {"database_name": "a/b.bndb"}, "path separator"),
        ({"backupNaming": "{timestamp}{stem}"}, {"database_name": "a .bndb"}, "can be named"),
        ({"maxBackups": [1]}, {}, "$.settings.maxBackups"),
        ({}, {"now": -1}, "$.now"),
    ],
)
def test_lint_invalid_input(autosave_registry, settings, arguments, fragment):
    result = lint(autosave_registry(), settings, **arguments)
    assert result["error"]["code"] == "invalid_input"
    assert fragment in result["error"]["message"]


# ---------------------------------------------------------------------------
# real system binaries (opt-in: BN_ORCH_REAL_BINARIES=1)
# ---------------------------------------------------------------------------

@requires_real_binaries
def test_real_system_binaries_are_not_databases(autosave_registry):
    binaries = system_binaries()
    if not binaries:
        pytest.skip("no system binaries on this machine")
    roots = tuple(sorted({os.path.dirname(path) for path in binaries}))
    registry = autosave_registry(*roots)
    for path in binaries:
        result = verify(registry, path)
        assert result["ok"] is False and result["error"]["code"] == "unsupported_binary", path
        assert "is not an SQLite database" in result["error"]["message"]
        assert result["meta"]["bytes_read"] > 0


@requires_real_binaries
@pytest.mark.parametrize("name", ["notepad.exe", "cmd.exe"])
def test_real_windows_programs_are_pe_and_not_databases(autosave_registry, name):
    path = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", name)
    if not os.path.isfile(path):
        pytest.skip(f"{name} is not available")
    result = verify(autosave_registry(os.path.dirname(path)), path)
    assert result["error"]["code"] == "unsupported_binary"
    assert result["error"]["details"] == {"format": "pe"}
    assert result["meta"]["inputs"][0]["name"].lower() == name
    assert result["meta"]["bytes_read"] == os.path.getsize(path)
    # The core reaches the same verdict on the same file.
    sqlite_header = plugins.import_core("autosave", "autosave", "sqlite_header")
    errors = plugins.import_core("autosave", "autosave", "errors")
    with pytest.raises(errors.ParseError, match="bad magic string"):
        sqlite_header.inspect_database_file(path)
