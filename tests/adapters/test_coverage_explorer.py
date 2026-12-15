"""coverage-explorer adapter tests (need a coverage-explorer checkout: see the plugin_registry fixture).

All coverage comes from synthetic inputs built here (coverage files written to tmp_path, a small Binary
Ninja-shaped analysis, and the bundled tiny_pe.bin); the tests that read real system binaries are gated
behind BN_ORCH_REAL_BINARIES and carry no coverage.
"""

from __future__ import annotations

import json
import os
import struct
import sys
import threading

import pytest
from realbin import requires_real_binaries  # tests/realbin.py (tests/ is on sys.path through its conftest)

from bn_orchestrator import plugins
from bn_orchestrator.adapters import coverage_explorer
from bn_orchestrator.adapters.base import StrictValidator, ToolSpec

PARSE = "coverage-explorer.parse_coverage"
MATCH = "coverage-explorer.match_modules"
REPORT = "coverage-explorer.compute_coverage"
FRONTIER = "coverage-explorer.find_frontier"
SET = "coverage-explorer.compute_set"
ALL_TOOLS = (PARSE, MATCH, REPORT, FRONTIER, SET)
MANIFEST = os.path.join(os.path.dirname(coverage_explorer.__file__), os.pardir, "manifest", "coverage-explorer.json")

BASE = 0x140000000  # tiny_pe.bin's ImageBase (tests/fixtures/builders.py)
RUNTIME = 0x7FF600000000  # where an "ASLR" trace saw the same image

# ---------------------------------------------------------------------------
# synthetic inputs
# ---------------------------------------------------------------------------


def drcov(modules, blocks, *, declared=None, windows=True, version=2, text_table=False):
    """A drcov log (module table version 2): modules are (id, base, end, path, checksum, timestamp)."""
    columns = "id, base, end, entry" + (", checksum, timestamp" if windows else "") + ", path"
    lines = [f"DRCOV VERSION: {version}", "DRCOV FLAVOR: drcov", f"Module Table: version 2, count {len(modules)}",
             f"Columns: {columns}"]
    for module_id, base, end, path, checksum, timestamp in modules:
        fields = [f"{module_id:3d}", f"0x{base:016x}", f"0x{end:016x}", f"0x{base:016x}"]
        if windows:
            fields += [f"0x{checksum:08x}", f"0x{timestamp:08x}"]
        lines.append(", ".join(fields) + ",  " + path)
    lines.append(f"BB Table: {len(blocks) if declared is None else declared} bbs")
    header = ("\n".join(lines) + "\n").encode()
    if text_table:
        rows = "".join(f"module[{m:3d}]: 0x{o:016x}, {s:3d}\n" for o, s, m in blocks)
        return header + ("module id, start, size:\n" + rows).encode()
    return header + b"".join(struct.pack("<IHH", offset, size, module_id) for offset, size, module_id in blocks)


#: Records of module 0 (offset, size, module id): main's blocks 0x1000 and 0x1010 in full, 8 of the 16
#: bytes of 0x1030, and helper's first block; one record of the second module.
RECORDS = [(0x1000, 16, 0), (0x1010, 16, 0), (0x1030, 8, 0), (0x2000, 8, 0), (0x500, 32, 1)]


def standard_log(name="tiny_pe.bin", size=0x2000, checksum=0, timestamp=0):
    modules = [(0, BASE, BASE + size, "C:\\build\\" + name, checksum, timestamp),
               (1, 0x7FF800000000, 0x7FF800010000, "C:\\Windows\\System32\\ntdll.dll", 0x1234, 0x5678)]
    return drcov(modules, RECORDS)


def write(tmp_path, name, content):
    path = tmp_path / name
    path.write_bytes(content if isinstance(content, bytes) else content.encode())
    return str(path)


def pe_with_identity(tmp_path, timestamp, checksum, name="ident.exe"):
    """tiny_pe.bin with a TimeDateStamp and CheckSum (offsets 0x48 and 0x98 in its fixed layout)."""
    from fixtures.builders import build_tiny_pe

    data = bytearray(build_tiny_pe())
    struct.pack_into("<I", data, 0x48, timestamp)
    struct.pack_into("<I", data, 0x98, checksum)
    return write(tmp_path, name, bytes(data))


def analysis(name="tiny_pe.bin", **binary):
    """Binary Ninja-shaped analysis (bn_binary_info + bn_functions + bn_cfg) of a two-function binary.

    main (0x140001000): 0x1000 -> 0x1010 | 0x1020, both -> 0x1030 (a diamond).
    helper (0x140002000): 0x2000 -> 0x2008; 0x2000 also ends in an unresolved indirect branch.
    """
    info = {"name": name, "image_base": hex(BASE)}
    info.update(binary)
    return {
        "binary": info,
        "functions": [
            {
                "address": "0x140001000",
                "name": "main",
                "blocks": [{"start": hex(BASE + start), "end": hex(BASE + start + 0x10)}
                           for start in (0x1000, 0x1010, 0x1020, 0x1030)],
                "edges": [{"source": hex(BASE + a), "target": hex(BASE + b)}
                          for a, b in ((0x1000, 0x1010), (0x1000, 0x1020), (0x1010, 0x1030), (0x1020, 0x1030))],
            },
            {
                "address": BASE + 0x2000,
                "blocks": [{"start": BASE + 0x2000, "end": BASE + 0x2008}, {"start": BASE + 0x2008, "end": BASE + 0x2010}],
                "edges": [{"source": BASE + 0x2000, "target": BASE + 0x2008}],
                "unresolved": [str(BASE + 0x2000)],
            },
        ],
    }


@pytest.fixture
def registry_ce(plugin_registry):
    return plugin_registry("coverage-explorer")


@pytest.fixture
def log_path(tmp_path):
    return write(tmp_path, "drcov.tiny.log", standard_log())


def test_coverage_files_beyond_the_document_limit_are_refused(plugin_registry, tmp_path, tiny_pe):
    registry = plugin_registry("coverage-explorer", max_document_bytes=64 * 1024)
    big = write(tmp_path, "big.txt", "tiny_pe.bin+1000\n" * 5000)  # about 85 KB of module+offset lines
    for tool, arguments in ((PARSE, {"path": big}), (MATCH, {"path": big, "binary_path": tiny_pe})):
        result = registry.dispatch(tool, arguments)
        assert result["error"]["code"] == "limit_exceeded", (tool, result["error"])
        assert "BN_ORCH_MAX_DOCUMENT_BYTES" in result["error"]["message"]
    assert registry.dispatch(PARSE, {"path": write(tmp_path, "small.txt", "tiny_pe.bin+1000\n")})["ok"] is True


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def code(result):
    assert result["ok"] is False, result["data"]
    return result["error"]["code"]


# ---------------------------------------------------------------------------
# tool specifications and manifest
# ---------------------------------------------------------------------------


def test_tool_specs_are_valid():
    names = [spec.name for spec in coverage_explorer.TOOLS]
    assert names == list(ALL_TOOLS)
    for spec in coverage_explorer.TOOLS:
        assert isinstance(spec, ToolSpec)
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) == set(spec.data_schema["properties"])
        assert len(spec.name) <= 40
        if spec.requirement == "bn_analysis":
            assert "analysis" in spec.input_schema["required"]
            assert spec.bn_sources == ("bn_binary_info", "bn_functions", "bn_cfg")
        else:
            assert spec.requirement == "raw_bytes" and "path" in spec.input_schema["required"]


def test_manifest_lists_exactly_the_tools():
    with open(MANIFEST, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    document = json.loads(raw)
    listed = [(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in document["tools"]]
    assert listed == [(spec.name, spec.requirement, spec.bn_sources) for spec in coverage_explorer.TOOLS]
    assert document["plugin_id"] == "coverage-explorer" and document["package"] == "coverage_explorer"


def test_missing_plugin_still_lists_the_tools(registry, log_path):
    for name in ALL_TOOLS:
        assert registry.get(name) is not None
    assert code(registry.dispatch(PARSE, {"path": log_path})) == "plugin_unavailable"
    arguments = {"analysis": analysis(), "path": log_path}
    assert code(registry.dispatch(REPORT, arguments)) == "plugin_unavailable"


# ---------------------------------------------------------------------------
# parse_coverage
# ---------------------------------------------------------------------------


def test_parse_drcov(registry_ce, log_path):
    data = ok(registry_ce.dispatch(PARSE, {"path": log_path}))
    assert data["format"] == "drcov" and data["drcov_version"] == 2 and data["drcov_flavor"] == "drcov"
    assert data["module_table_version"] == 2
    assert data["records"] == {"total": 5, "sized": 5, "unsized": 0, "bytes": 80, "modules_with_records": 2}
    first, second = data["modules"]["items"]
    assert first["name"] == "tiny_pe.bin" and first["base"] == "0x140000000" and first["size"] == 0x2000
    assert first["records"] == 4 and first["first_offset"] == "0x1000" and first["end_offset"] == "0x2008"
    assert first["pe_checksum"] is None and first["pe_timestamp"] is None and first["entry"] == "0x140000000"
    assert second["pe_checksum"] == "0x1234" and second["pe_timestamp"] == 0x5678
    assert data["file"]["size"] == os.path.getsize(log_path)


def test_parse_orders_and_pages_modules(registry_ce, tmp_path):
    modules = [(0, 0x1000, 0x2000, "a.dll", 0, 0), (1, 0x3000, 0x4000, "b.dll", 0, 0), (2, 0x5000, 0x6000, "c.dll", 0, 0)]
    path = write(tmp_path, "three.log", drcov(modules, [(0, 4, 2), (4, 4, 2), (0, 4, 1)], windows=False))
    result = registry_ce.dispatch(PARSE, {"path": path, "order": "records", "limit": 2})
    page = ok(result)["modules"]
    assert [item["name"] for item in page["items"]] == ["c.dll", "b.dll"]
    assert page["total"] == 3 and page["next_offset"] == 2 and result["meta"]["truncated"] is True
    last = ok(registry_ce.dispatch(PARSE, {"path": path, "order": "records", "offset": 2}))["modules"]["items"]
    assert last[0]["name"] == "a.dll" and last[0]["records"] == 0 and last[0]["first_offset"] is None


def test_parse_module_offset_and_address_lists(registry_ce, tmp_path):
    text = write(tmp_path, "lighthouse.txt", "# comment\ntiny_pe.bin+1000\nC:\\x\\tiny_pe.bin+0x1010\nbogus line\n")
    data = ok(result := registry_ce.dispatch(PARSE, {"path": text}))
    assert data["format"] == "module+offset" and data["drcov_version"] is None
    assert data["records"]["unsized"] == 2 and [m["name"] for m in data["modules"]["items"]] == ["tiny_pe.bin"] * 2
    assert any("malformed" in warning for warning in result["warnings"])
    listing = write(tmp_path, "addresses.txt", "0x140001000\n140001010 ; main+0x10\n0x100\n")
    data = ok(result := registry_ce.dispatch(PARSE, {"path": listing, "base": "0x140000000"}))
    assert data["format"] == "address-list" and data["records"]["total"] == 2
    assert data["modules"]["items"][0]["base"] == "0x140000000"
    assert any("below the base address" in warning for warning in result["warnings"])


def test_parse_empty_bb_table_is_an_honest_empty_answer(registry_ce, tmp_path):
    path = write(tmp_path, "empty-table.log", drcov([(0, BASE, BASE + 0x2000, "tiny_pe.bin", 0, 0)], []))
    result = registry_ce.dispatch(PARSE, {"path": path})
    assert ok(result)["records"]["total"] == 0
    assert any("without any usable record" in warning for warning in result["warnings"])


def test_parse_truncated_block_table_reads_what_is_there(registry_ce, tmp_path):
    content = standard_log()[:-6]  # the last 8-byte entry is cut short
    path = write(tmp_path, "cut.log", content)
    result = registry_ce.dispatch(PARSE, {"path": path})
    assert ok(result)["records"]["total"] == 4
    assert any("truncated" in warning for warning in result["warnings"])
    strict = registry_ce.dispatch(PARSE, {"path": path, "strict": True})
    assert code(strict) == "analysis_failed" and "drcov coverage file" in strict["error"]["message"]


def test_parse_truncated_header_is_analysis_failed(registry_ce, tmp_path):
    path = write(tmp_path, "header.log", standard_log()[:80])
    result = registry_ce.dispatch(PARSE, {"path": path})
    assert code(result) == "analysis_failed" and "cannot be parsed as a drcov" in result["error"]["message"]


@pytest.mark.parametrize(
    "name, content, fragment",
    [
        ("empty.log", b"", "is empty"),
        ("garbage.bin", b"\x00\x01\x02\xffgarbage that is no coverage\n", "not a coverage file"),
        ("x.elf", b"\x7fELF" + bytes(60), "elf executable"),
    ],
)
def test_parse_refuses_what_is_not_coverage(registry_ce, tmp_path, name, content, fragment):
    result = registry_ce.dispatch(PARSE, {"path": write(tmp_path, name, content)})
    assert code(result) == "unsupported_binary" and fragment in result["error"]["message"]


def test_parse_refuses_a_pe_image(registry_ce, tiny_pe):
    result = registry_ce.dispatch(PARSE, {"path": tiny_pe})
    assert code(result) == "unsupported_binary" and "pe executable" in result["error"]["message"]


def test_parse_forced_format_mismatch_is_analysis_failed(registry_ce, tmp_path):
    path = write(tmp_path, "addresses.txt", "0x401000\n")
    result = registry_ce.dispatch(PARSE, {"path": path, "source_format": "drcov"})
    assert code(result) == "analysis_failed"


def test_parse_rejects_bad_arguments(registry_ce, log_path):
    assert code(registry_ce.dispatch(PARSE, {"path": log_path, "source_format": "lcov"})) == "invalid_input"
    assert code(registry_ce.dispatch(PARSE, {"path": log_path, "limit": 0})) == "invalid_input"


def test_parse_module_size_beyond_json_numbers_is_null(registry_ce, tmp_path):
    """A damaged module table may declare a 64-bit module size; it cannot be an exact JSON number."""
    path = write(tmp_path, "wide.log", drcov([(0, 0, 0xFFFFFFFFFFFFFFFF, "a.exe", 0, 0)], [(0x10, 4, 0)], windows=False))
    result = registry_ce.dispatch(PARSE, {"path": path})
    assert ok(result)["modules"]["items"][0]["size"] is None
    assert any("above 2**53-1" in warning for warning in result["warnings"])


def test_match_module_size_beyond_json_numbers_is_null(registry_ce, tmp_path, tiny_pe):
    path = write(tmp_path, "wide.log", drcov([(0, 0, 0xFFFFFFFFFFFFFFFF, "tiny_pe.bin", 0, 0)], [(0x10, 4, 0)],
                                             windows=False))
    result = registry_ce.dispatch(MATCH, {"path": path, "binary_path": tiny_pe})
    assert ok(result)["modules"]["items"][0]["size"] is None
    assert any("above 2**53-1" in warning for warning in result["warnings"])


def test_address_list_at_the_top_of_the_address_space_is_analysis_failed(registry_ce, tmp_path):
    """The core builds a module one byte too large here and raises ValueError; that is a bad file, not a crash."""
    path = write(tmp_path, "top.txt", "0xffffffffffffffff\n")
    for tool, arguments in ((PARSE, {"path": path}), (REPORT, {"analysis": analysis(), "path": path})):
        result = registry_ce.dispatch(tool, arguments)
        assert code(result) == "analysis_failed" and "cannot be read as address-list coverage" in result["error"]["message"]


def test_parse_warns_that_base_is_for_address_lists(registry_ce, log_path):
    result = registry_ce.dispatch(PARSE, {"path": log_path, "base": "0x1000"})
    assert ok(result)["format"] == "drcov"
    assert any("base applies to address lists only" in warning for warning in result["warnings"])


def test_match_image_size_is_bounded(registry_ce, log_path, tiny_pe):
    too_big = registry_ce.dispatch(MATCH, {"path": log_path, "binary_path": tiny_pe, "image_size": 1 << 60})
    assert code(too_big) == "invalid_input"
    largest = registry_ce.dispatch(MATCH, {"path": log_path, "binary_path": tiny_pe, "image_base": 0,
                                           "image_size": (1 << 53) - 1})
    assert ok(largest)["binary"]["size"] == (1 << 53) - 1


def test_core_limit_errors_become_limit_exceeded(registry_ce, log_path, monkeypatch):
    real_import = plugins.import_core
    errors = real_import("coverage-explorer", "coverage_explorer", "errors")
    parsers = real_import("coverage-explorer", "coverage_explorer", "parsers")

    class Parsers:
        detect_format = staticmethod(parsers.detect_format)

        @staticmethod
        def parse_coverage(*args, **kwargs):
            raise errors.LimitError("more than 16777216 records")

    def fake(plugin_id, pkg, module=""):
        return Parsers if module == "parsers" else real_import(plugin_id, pkg, module)

    monkeypatch.setattr(plugins, "import_core", fake)
    result = registry_ce.dispatch(PARSE, {"path": log_path})
    assert code(result) == "limit_exceeded" and "16777216" in result["error"]["message"]


# ---------------------------------------------------------------------------
# match_modules
# ---------------------------------------------------------------------------


def test_match_by_name(registry_ce, log_path, tiny_pe):
    data = ok(result := registry_ce.dispatch(MATCH, {"path": log_path, "binary_path": tiny_pe}))
    assert data["binary"] == {"name": "tiny_pe.bin", "format": "pe", "image_base": "0x140000000", "size": 0x2000,
                              "pe_timestamp": 0, "pe_checksum": "0x0", "pe_machine": "0x8664"}
    assert data["matched_modules"] == 1 and data["mapped_records"] == 4
    first, second = data["modules"]["items"]
    assert first["status"] == "matched" and first["reason"] == "name"
    assert first["mapped"] == {"start": "0x140001000", "end": "0x140002008", "records": 4}
    assert second["status"] == "unmatched" and second["mapped"] is None
    assert result["meta"]["bytes_read"] == os.path.getsize(log_path) + 1024 and len(result["meta"]["inputs"]) == 2


def test_match_by_pe_identity_and_rejection(registry_ce, tmp_path):
    binary = pe_with_identity(tmp_path, 0x5F000000, 0xABCD)
    modules = [(0, BASE, BASE + 0x2000, "renamed-by-the-tracer.exe", 0xABCD, 0x5F000000),
               (1, BASE, BASE + 0x2000, "ident.exe", 0xABCD, 0x11111111)]
    path = write(tmp_path, "ident.log", drcov(modules, [(0x1000, 4, 0), (0x1000, 4, 1)]))
    data = ok(result := registry_ce.dispatch(MATCH, {"path": path, "binary_path": binary}))
    by_id = {item["id"]: item for item in data["modules"]["items"]}
    assert by_id[0]["status"] == "matched" and by_id[0]["reason"] == "pe_header"
    assert by_id[1]["status"] == "rejected" and "PE timestamp" in by_id[1]["rejection"]
    assert any("another build" in warning for warning in result["warnings"])


def test_match_by_size_and_none(registry_ce, tmp_path, tiny_pe):
    path = write(tmp_path, "size.log", drcov([(0, 0x10000, 0x12000, "other.bin", 0, 0)], [(0x1000, 4, 0)]))
    item = ok(registry_ce.dispatch(MATCH, {"path": path, "binary_path": tiny_pe}))["modules"]["items"][0]
    assert item["status"] == "matched" and item["reason"] == "size"
    path = write(tmp_path, "none.log", drcov([(0, 0x10000, 0x90000, "other.bin", 0, 0)], [(0x1000, 4, 0)]))
    result = registry_ce.dispatch(MATCH, {"path": path, "binary_path": tiny_pe})
    assert ok(result)["matched_modules"] == 0
    assert any("pass module_id" in warning for warning in result["warnings"])


def test_match_non_pe_binary_and_overrides(registry_ce, tmp_path, log_path):
    elf = write(tmp_path, "tiny_pe.bin.elf", b"\x7fELF\x02\x01\x01" + bytes(57))
    text = write(tmp_path, "mo.txt", "tiny_pe.bin.elf+10\n")
    result = registry_ce.dispatch(MATCH, {"path": text, "binary_path": elf, "image_base": "0x400000", "image_size": 4096})
    data = ok(result)
    assert data["binary"]["format"] == "elf" and data["binary"]["pe_timestamp"] is None
    assert data["binary"]["image_base"] == "0x400000" and data["binary"]["size"] == 4096
    assert data["modules"]["items"][0]["mapped"] == {"start": "0x400010", "end": "0x400011", "records": 1}
    assert any("not a PE image" in warning for warning in result["warnings"])
    plain = ok(registry_ce.dispatch(MATCH, {"path": log_path, "binary_path": elf}))
    assert plain["binary"]["image_base"] == "0x0" and plain["binary"]["size"] == 0


def test_match_address_list_names_no_module(registry_ce, tmp_path, tiny_pe):
    listing = write(tmp_path, "addresses.txt", "0x140001000\n")
    result = registry_ce.dispatch(MATCH, {"path": listing, "binary_path": tiny_pe})
    assert ok(result)["modules"]["items"][0]["status"] == "address_list"
    assert any("names no module" in warning for warning in result["warnings"])


def test_match_errors(registry_ce, tmp_path, log_path):
    damaged = bytearray(0x58)
    damaged[0:2] = b"MZ"
    damaged[0x3C:0x40] = (0x40).to_bytes(4, "little")
    damaged[0x40:0x44] = b"PE\0\0"
    result = registry_ce.dispatch(MATCH, {"path": log_path, "binary_path": write(tmp_path, "bad.exe", bytes(damaged))})
    assert code(result) == "analysis_failed" and "header cannot be read" in result["error"]["message"]
    empty = registry_ce.dispatch(MATCH, {"path": log_path, "binary_path": write(tmp_path, "empty.exe", b"")})
    assert code(empty) == "unsupported_binary"
    missing = registry_ce.dispatch(MATCH, {"path": log_path, "binary_path": str(tmp_path / "nope.exe")})
    assert code(missing) == "file_not_found"


# ---------------------------------------------------------------------------
# compute_coverage
# ---------------------------------------------------------------------------


def test_compute_coverage_from_drcov(registry_ce, log_path):
    result = registry_ce.dispatch(REPORT, {"analysis": analysis(), "path": log_path})
    data = ok(result)
    assert data["totals"] == {"functions": 2, "functions_covered": 2, "blocks": 6, "blocks_covered": 4,
                              "percent": 66.67}
    main, helper = data["functions"]["items"]
    assert main == {"address": "0x140001000", "name": "main", "blocks": 4, "blocks_covered": 3, "percent": 75.0,
                    "bytes": 64, "bytes_covered": 40, "partial_blocks": 1, "hits": 1}
    assert helper["name"] == "sub_140002000" and helper["blocks_covered"] == 1 and helper["percent"] == 50.0
    coverage = data["coverage"]
    assert coverage["source"] == "file" and coverage["format"] == "drcov" and coverage["records"] == 5
    assert coverage["mapped_records"] == 4 and coverage["modules"] == [{"id": 0, "name": "tiny_pe.bin", "reason": "name"}]
    assert coverage["profile"] == {"ranges": 3, "points": 0, "bytes": 48, "max_depth": 1}
    assert coverage["outside"] == {"ranges": 0, "bytes": 0} and coverage["slide"] is None
    assert result["meta"]["analysis_source"] == "caller_supplied"


def test_compute_coverage_order_paging_and_touched_only(registry_ce, tmp_path):
    path = write(tmp_path, "main-only.log", drcov([(0, BASE, BASE + 0x2000, "tiny_pe.bin", 0, 0)], [(0x1000, 16, 0)]))
    by_address = ok(registry_ce.dispatch(REPORT, {"analysis": analysis(), "path": path, "order": "address"}))
    assert [row["name"] for row in by_address["functions"]["items"]] == ["main", "sub_140002000"]
    touched = registry_ce.dispatch(REPORT, {"analysis": analysis(), "path": path, "touched_only": True, "limit": 1})
    page = ok(touched)["functions"]
    assert page["total"] == 1 and page["items"][0]["name"] == "main" and touched["meta"]["truncated"] is False
    paged = registry_ce.dispatch(REPORT, {"analysis": analysis(), "path": path, "limit": 1})
    assert ok(paged)["functions"]["next_offset"] == 1 and paged["meta"]["truncated"] is True


def test_compute_coverage_from_module_offset_text(registry_ce, tmp_path):
    path = write(tmp_path, "mo.txt", "tiny_pe.bin+1020\ntiny_pe.bin+1020\nother.dll+5\n")
    data = ok(registry_ce.dispatch(REPORT, {"analysis": analysis(), "path": path}))
    assert data["totals"]["blocks_covered"] == 1 and data["coverage"]["profile"]["points"] == 1
    assert data["functions"]["items"][0]["hits"] == 2


def test_compute_coverage_estimates_the_aslr_slide(registry_ce, tmp_path):
    addresses = [RUNTIME + offset for offset in (0x1000, 0x1004, 0x1010, 0x1030, 0x2000)]
    path = write(tmp_path, "trace.txt", "".join(f"{address:#x}\n" for address in addresses))
    result = registry_ce.dispatch(REPORT, {"analysis": analysis(), "path": path})
    data = ok(result)
    assert data["coverage"]["format"] == "address-list"
    assert data["coverage"]["slide"] == f"{BASE - RUNTIME:+#x}" and data["totals"]["blocks_covered"] == 4
    assert any("recorded with the module at 0x7ff600000000" in warning for warning in result["warnings"])


def test_compute_coverage_with_runtime_base_and_records(registry_ce):
    records = [{"address": hex(RUNTIME + 0x1020), "size": 4}, {"address": RUNTIME + 0x2008}]
    arguments = {"analysis": analysis(), "records": records, "runtime_base": hex(RUNTIME), "module_id": 3}
    result = registry_ce.dispatch(REPORT, arguments)
    data = ok(result)
    assert data["coverage"]["source"] == "records" and data["coverage"]["file"] is None
    assert data["totals"]["blocks_covered"] == 2 and data["coverage"]["profile"] == {
        "ranges": 1, "points": 1, "bytes": 4, "max_depth": 1}
    assert any("module_id applies" in warning for warning in result["warnings"])


def test_records_outside_analysed_code_are_reported(registry_ce):
    records = [{"address": BASE + 0x1000, "size": 16}, {"address": BASE + 0x9000, "size": 32}]
    result = registry_ce.dispatch(REPORT, {"analysis": analysis(), "records": records})
    assert ok(result)["coverage"]["outside"] == {"ranges": 1, "bytes": 32}
    assert any("lie in no supplied basic block" in warning for warning in result["warnings"])


def test_unplaceable_records_warn_and_then_fail(registry_ce):
    records = [{"address": 0x10}, {"address": 0x20}]
    result = registry_ce.dispatch(REPORT, {"analysis": analysis(), "records": records})
    assert code(result) == "invalid_input" and "falls inside a supplied basic block" in result["error"]["message"]
    assert any("no page-aligned slide fits" in warning for warning in result["warnings"])


def test_module_id_chooses_and_validates(registry_ce, tmp_path, log_path):
    path = write(tmp_path, "other.log", drcov([(7, 0x10000, 0x90000, "renamed.exe", 0, 0)], [(0x1010, 16, 7)]))
    failed = registry_ce.dispatch(REPORT, {"analysis": analysis(), "path": path})
    assert code(failed) == "invalid_input"
    assert "Candidates: 7: renamed.exe (1 records)" in failed["error"]["message"]
    chosen = ok(registry_ce.dispatch(REPORT, {"analysis": analysis(), "path": path, "module_id": 7}))
    assert chosen["coverage"]["modules"] == [{"id": 7, "name": "renamed.exe", "reason": "chosen"}]
    assert chosen["totals"]["blocks_covered"] == 1
    unknown = registry_ce.dispatch(REPORT, {"analysis": analysis(), "path": log_path, "module_id": 9})
    assert code(unknown) == "invalid_input" and "no coverage module with id 9" in unknown["error"]["message"]
    rebased = registry_ce.dispatch(REPORT, {"analysis": analysis(), "path": log_path, "runtime_base": 0})
    assert any("runtime_base applies" in warning for warning in rebased["warnings"])


def test_other_build_is_rejected(registry_ce, tmp_path):
    path = write(tmp_path, "build.log", standard_log(timestamp=0x11111111))
    result = registry_ce.dispatch(REPORT, {"analysis": analysis(pe_timestamp=0x22222222), "path": path})
    assert code(result) == "invalid_input" and "PE timestamp" in result["error"]["message"]


def test_coverage_input_must_be_path_xor_records(registry_ce, log_path):
    both = registry_ce.dispatch(REPORT, {"analysis": analysis(), "path": log_path, "records": [{"address": 1}]})
    assert code(both) == "invalid_input" and "either as path" in both["error"]["message"]
    assert code(registry_ce.dispatch(REPORT, {"analysis": analysis()})) == "invalid_input"


def test_coverage_file_without_records_fails(registry_ce, tmp_path):
    path = write(tmp_path, "empty-table.log", drcov([(0, BASE, BASE + 0x2000, "tiny_pe.bin", 0, 0)], []))
    result = registry_ce.dispatch(REPORT, {"analysis": analysis(), "path": path})
    assert code(result) == "analysis_failed" and "no usable coverage records" in result["error"]["message"]


def test_garbage_coverage_file_in_bn_tools(registry_ce, tmp_path, tiny_pe):
    assert code(registry_ce.dispatch(REPORT, {"analysis": analysis(), "path": tiny_pe})) == "unsupported_binary"
    path = write(tmp_path, "junk.bin", b"\xde\xad\xbe\xef\x00junk")
    assert code(registry_ce.dispatch(FRONTIER, {"analysis": analysis(), "path": path})) == "unsupported_binary"


def test_malformed_analysis(registry_ce, log_path):
    bad = analysis()
    bad["functions"][0]["blocks"][0] = {"start": hex(BASE + 0x1010), "end": hex(BASE + 0x1000)}
    result = registry_ce.dispatch(REPORT, {"analysis": bad, "path": log_path})
    assert code(result) == "invalid_input" and "$.analysis.functions[0].blocks[0]" in result["error"]["message"]
    schema = registry_ce.dispatch(REPORT, {"analysis": {"binary": {"name": "x"}, "functions": []}, "path": log_path})
    assert code(schema) == "invalid_input"
    extra = analysis()
    extra["functions"][0]["xrefs"] = []
    assert code(registry_ce.dispatch(REPORT, {"analysis": extra, "path": log_path})) == "invalid_input"


def test_implausibly_large_block_is_invalid_input(registry_ce, log_path):
    """Byte totals stay exact JSON numbers: a 'block' spanning the address space is refused, not summed."""
    bad = analysis()
    bad["functions"][0]["blocks"].append({"start": 0, "end": hex((1 << 64) - 1)})
    for tool, extra in ((REPORT, {}), (FRONTIER, {}), (SET, {"expression": "ALL"})):
        arguments = {"analysis": bad, **extra}
        arguments["a_path" if tool == SET else "path"] = log_path
        result = registry_ce.dispatch(tool, arguments)
        assert code(result) == "invalid_input" and "$.analysis.functions[0].blocks[4]" in result["error"]["message"]


def test_analysis_size_limit(registry_ce, log_path, monkeypatch):
    monkeypatch.setattr(coverage_explorer, "MAX_TOTAL_BLOCKS", 5)
    result = registry_ce.dispatch(REPORT, {"analysis": analysis(), "path": log_path})
    assert code(result) == "limit_exceeded" and result["error"]["details"]["max_blocks"] == 5


def test_many_functions_and_dangling_edges(registry_ce, tmp_path):
    functions = [{"address": BASE + 0x10000 + 0x10 * i, "blocks": [{"start": BASE + 0x10000 + 0x10 * i,
                                                                     "end": BASE + 0x10008 + 0x10 * i}]}
                 for i in range(1100)]
    data = analysis()
    data["functions"][0]["edges"].append({"source": BASE + 0x1030, "target": BASE + 0x7000})
    data["functions"] += functions
    path = write(tmp_path, "main.log", drcov([(0, BASE, BASE + 0x20000, "tiny_pe.bin", 0, 0)], [(0x1000, 16, 0)]))
    result = registry_ce.dispatch(REPORT, {"analysis": data, "path": path, "limit": 5})
    assert ok(result)["totals"]["functions"] == 1102
    assert any("1 of the supplied CFG edges" in warning for warning in result["warnings"])


# ---------------------------------------------------------------------------
# find_frontier
# ---------------------------------------------------------------------------


def test_find_frontier(registry_ce, log_path):
    result = registry_ce.dispatch(FRONTIER, {"analysis": analysis(), "path": log_path, "order": "address"})
    data = ok(result)
    assert data["totals"] == {"blocks": 6, "blocks_covered": 4, "frontier_blocks": 2, "frontier_edges": 2,
                              "unresolved_covered": 1}
    first, second = data["frontier"]["items"]
    assert first == {"block": "0x140001000", "block_end": "0x140001010", "function": "0x140001000",
                     "function_name": "main", "uncovered_successors": ["0x140001020"], "successor_count": 1,
                     "reachable": [1], "behind": 1}
    assert second["block"] == "0x140002000" and second["function_name"] == "sub_140002000"
    assert data["unresolved"] == [{"block": "0x140002000", "function": "0x140002000",
                                   "function_name": "sub_140002000"}]
    assert result["meta"]["truncated"] is False


def test_frontier_orders_by_reach_and_pages(registry_ce, tmp_path):
    data = analysis()
    data["functions"][1]["blocks"].append({"start": BASE + 0x2010, "end": BASE + 0x2018})
    data["functions"][1]["edges"].append({"source": BASE + 0x2008, "target": BASE + 0x2010})
    path = write(tmp_path, "cov.log", standard_log())
    result = registry_ce.dispatch(FRONTIER, {"analysis": data, "path": path, "limit": 1})
    page = ok(result)["frontier"]
    assert page["items"][0]["block"] == "0x140002000" and page["items"][0]["behind"] == 2
    assert page["next_offset"] == 1 and result["meta"]["truncated"] is True


def test_frontier_without_edges_is_honest(registry_ce, log_path):
    data = analysis()
    for function in data["functions"]:
        function.pop("edges")
    result = registry_ce.dispatch(FRONTIER, {"analysis": data, "path": log_path})
    assert ok(result)["frontier"]["total"] == 0
    assert any("missing edges hide frontier blocks" in warning for warning in result["warnings"])


def test_frontier_caps_successors_and_unresolved(registry_ce, monkeypatch, log_path):
    monkeypatch.setattr(coverage_explorer, "MAX_LISTED_SUCCESSORS", 0)
    monkeypatch.setattr(coverage_explorer, "MAX_LISTED_UNRESOLVED", 0)
    # the data_schema keeps its registration-time maxItems, so a cap of 0 still validates
    result = registry_ce.dispatch(FRONTIER, {"analysis": analysis(), "path": log_path})
    data = ok(result)
    assert data["frontier"]["items"][0]["uncovered_successors"] == [] and data["unresolved"] == []
    assert data["frontier"]["items"][0]["successor_count"] == 1 and result["meta"]["truncated"] is True


def test_frontier_reports_an_exhausted_reach_budget(registry_ce, monkeypatch, log_path):
    real_import = plugins.import_core
    index = real_import("coverage-explorer", "coverage_explorer", "index")
    monkeypatch.setattr(index, "FRONTIER_BUDGET", 0)
    result = registry_ce.dispatch(FRONTIER, {"analysis": analysis(), "path": log_path})
    assert ok(result)["frontier"]["items"][0]["behind"] is None
    assert any("visit budget" in warning for warning in result["warnings"])


# ---------------------------------------------------------------------------
# compute_set
# ---------------------------------------------------------------------------


@pytest.fixture
def two_sets(tmp_path):
    a = write(tmp_path, "a.log", drcov([(0, BASE, BASE + 0x2000, "tiny_pe.bin", 0, 0)], [(0x1000, 16, 0), (0x1010, 16, 0)]))
    b = write(tmp_path, "b.txt", "tiny_pe.bin+1000\ntiny_pe.bin+1020\ntiny_pe.bin+2008\n")
    return a, b


def test_compute_set_difference(registry_ce, two_sets):
    a, b = two_sets
    result = registry_ce.dispatch(SET, {"analysis": analysis(), "expression": "b-a", "a_path": a, "b_path": b})
    data = ok(result)
    assert data["expression"] == "b - a"
    assert [item["start"] for item in data["blocks"]["items"]] == ["0x140001020", "0x140002008"]
    assert data["blocks"]["items"][0] == {"start": "0x140001020", "end": "0x140001030", "function": "0x140001000",
                                          "function_name": "main"}
    assert data["result"] == {"blocks": 2, "bytes": 24, "functions_touched": 2, "universe_blocks": 6}
    assert [(item["name"], item["blocks"]) for item in data["sets"]] == [("A", 2), ("B", 3)]
    assert len(result["meta"]["inputs"]) == 2


def test_compute_set_uses_the_analysis(registry_ce, two_sets):
    a, b = two_sets
    everything = ok(registry_ce.dispatch(SET, {"analysis": analysis(), "expression": "ALL - (A | B)", "a_path": a,
                                               "b_path": b}))
    assert [item["start"] for item in everything["blocks"]["items"]] == ["0x140001030", "0x140002000"]
    touched = registry_ce.dispatch(SET, {"analysis": analysis(), "expression": "TOUCHED(A) - A", "a_path": a,
                                         "limit": 1})
    assert ok(touched)["blocks"]["total"] == 2 and touched["meta"]["truncated"] is True
    empty = registry_ce.dispatch(SET, {"analysis": analysis(), "expression": "A & ~A", "a_path": a})
    assert ok(empty)["blocks"]["total"] == 0 and any("selects no basic block" in w for w in empty["warnings"])


@pytest.mark.parametrize("expression, fragment", [("A - C", "unknown coverage set"), ("A - (", "cannot be evaluated")])
def test_compute_set_bad_expressions(registry_ce, two_sets, expression, fragment):
    a, _ = two_sets
    result = registry_ce.dispatch(SET, {"analysis": analysis(), "expression": expression, "a_path": a})
    assert code(result) == "invalid_input" and fragment in result["error"]["message"]


def test_compute_set_names_the_failing_set(registry_ce, two_sets, tmp_path):
    a, _ = two_sets
    other = write(tmp_path, "other.txt", "elsewhere.dll+10\n")
    result = registry_ce.dispatch(SET, {"analysis": analysis(), "expression": "A | B", "a_path": a, "b_path": other})
    assert code(result) == "invalid_input" and "set B (other.txt)" in result["error"]["message"]


# ---------------------------------------------------------------------------
# cancellation and JSON-safe totals
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "tool, module, attribute",
    [
        (PARSE, "parsers", "parse_coverage"),
        (REPORT, "index", "ViewIndex.function_rows"),
        (FRONTIER, "index", "ViewIndex.frontier"),
        (SET, "algebra", "evaluate"),
    ],
)
def test_long_core_calls_stop_when_the_call_is_cancelled(registry_ce, monkeypatch, log_path, tool, module, attribute):
    """The core's cancelled hook is wired to the call: a cancel stops the core, and is not reported as bad input."""
    owner = plugins.import_core("coverage-explorer", "coverage_explorer", module)
    *path, name = attribute.split(".")
    for part in path:
        owner = getattr(owner, part)
    real = getattr(owner, name)
    event = threading.Event()
    hooks, outcomes = [], []

    def cancel_on_entry(*args, **kwargs):
        hooks.append(kwargs.get("cancelled"))
        event.set()  # the call is cancelled while this core function runs
        try:
            value = real(*args, **kwargs)
        except BaseException:
            outcomes.append("stopped")
            raise
        outcomes.append("finished")
        return value

    monkeypatch.setattr(owner, name, cancel_on_entry)
    arguments = {
        PARSE: {"path": log_path},
        REPORT: {"analysis": analysis(), "path": log_path},
        FRONTIER: {"analysis": analysis(), "path": log_path},
        SET: {"analysis": analysis(), "expression": "A | ~A", "a_path": log_path},
    }[tool]
    result = registry_ce.dispatch(tool, arguments, cancel_event=event)
    assert code(result) == "cancelled", result["error"]
    assert len(hooks) == 1 and callable(hooks[0]) and hooks[0]() is True
    assert outcomes == ["stopped"]


def test_byte_totals_beyond_json_numbers_are_null(registry_ce, monkeypatch, log_path):
    """Text drcov sizes reach 2**32-1, so a large file can sum past 2**53-1; such a total is null, not a crash."""
    monkeypatch.setattr(coverage_explorer, "MAX_SAFE_INTEGER", 40)  # stands in for 2**53-1 (a real file needs ~50 MiB)
    result = registry_ce.dispatch(PARSE, {"path": log_path})
    assert ok(result)["records"]["bytes"] is None and ok(result)["records"]["total"] == 5
    assert any("record byte total exceeds 2**53-1" in warning for warning in result["warnings"])
    records = [{"address": hex(BASE + 0x1000), "size": 48}, {"address": hex(BASE + 0x9000), "size": 64}]
    result = registry_ce.dispatch(REPORT, {"analysis": analysis(), "records": records})
    summary = ok(result)["coverage"]
    assert summary["profile"]["bytes"] is None and summary["outside"]["bytes"] is None
    assert summary["outside"]["ranges"] == 1
    assert sum("byte total exceeds 2**53-1" in warning for warning in result["warnings"]) == 2


# ---------------------------------------------------------------------------
# real system binaries (opt-in; never part of the coverage)
# ---------------------------------------------------------------------------


def _pe_identity(data):
    offset = struct.unpack_from("<I", data, 0x3C)[0]
    timestamp = struct.unpack_from("<I", data, offset + 8)[0]
    optional = offset + 24
    image_base = struct.unpack_from("<Q", data, optional + 24)[0]
    size_of_image, checksum = struct.unpack_from("<I", data, optional + 56)[0], struct.unpack_from("<I", data, optional + 64)[0]
    return timestamp, checksum, image_base, size_of_image


def _windows_binaries():
    root = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
    return [os.path.join(root, name) for name in ("notepad.exe", "cmd.exe") if os.path.isfile(os.path.join(root, name))]


@requires_real_binaries
@pytest.mark.skipif(sys.platform != "win32", reason="Windows system binaries")
def test_real_windows_binaries(plugin_registry, tmp_path):
    binaries = _windows_binaries()
    if not binaries:
        pytest.skip("no Windows system binaries found")
    registry = plugin_registry("coverage-explorer", allowed_roots=(os.path.dirname(binaries[0]), str(tmp_path)))
    for binary in binaries:
        name = os.path.basename(binary)
        refused = registry.dispatch(PARSE, {"path": binary})
        assert code(refused) == "unsupported_binary" and "not a coverage file" in refused["error"]["message"]
        with open(binary, "rb") as handle:
            timestamp, checksum, image_base, size_of_image = _pe_identity(handle.read(4096))
        modules = [(0, 0x7FF700000000, 0x7FF700000000 + size_of_image, "C:\\traced\\renamed.exe", checksum, timestamp),
                   (1, 0x7FF900000000, 0x7FF900100000, "C:\\Windows\\System32\\KERNEL32.DLL", 0, 0)]
        log = write(tmp_path, f"drcov.{name}.log", drcov(modules, [(0x1000, 16, 0), (0x2000, 8, 0), (0x10, 4, 1)]))
        data = ok(registry.dispatch(MATCH, {"path": log, "binary_path": binary}))
        assert data["binary"]["format"] == "pe" and data["binary"]["pe_machine"] == "0x8664"
        assert data["binary"]["image_base"] == hex(image_base) and data["binary"]["size"] == size_of_image
        matched = data["modules"]["items"][0]
        assert matched["id"] == 0 and matched["status"] == "matched" and matched["reason"] == "pe_header"
        assert matched["mapped"]["start"] == hex(image_base + 0x1000) and data["mapped_records"] == 2
