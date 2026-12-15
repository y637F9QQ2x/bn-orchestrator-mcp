"""byte-atlas adapter tests (need a byte-atlas checkout: see the plugin_registry fixture).

All coverage comes from synthetic inputs built here (and the bundled tiny_pe.bin); the tests that read
real system binaries are gated behind BN_ORCH_REAL_BINARIES and carry no coverage.
"""

from __future__ import annotations

import json
import math
import os
import random
import threading
import time

import pytest
from realbin import requires_real_binaries  # tests/realbin.py (tests/ is on sys.path through its conftest)

from bn_orchestrator import plugins
from bn_orchestrator.adapters import byte_atlas
from bn_orchestrator.adapters.base import StrictValidator, ToolSpec

REGIONS = "byte-atlas.find_regions"
ENTROPY = "byte-atlas.compute_entropy"
PAIRS = "byte-atlas.compute_byte_pairs"
PIXEL = "byte-atlas.resolve_pixel"
RAW_TOOLS = (REGIONS, ENTROPY, PAIRS)
MANIFEST = os.path.join(os.path.dirname(byte_atlas.__file__), os.pardir, "manifest", "byte-atlas.json")


def noise(size: int, seed: int = 1) -> bytes:
    """Deterministic pseudo-random bytes (uniform, so they test as random)."""
    return random.Random(seed).randbytes(size)


def text(size: int) -> bytes:
    sentence = b"The quick brown fox jumps over the lazy dog. "
    return (sentence * (size // len(sentence) + 1))[:size]


def write(tmp_path, name: str, content: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(content)
    return str(path)


@pytest.fixture
def registry_ba(plugin_registry):
    return plugin_registry("byte-atlas")


@pytest.fixture
def packed(tmp_path):
    """8 KiB of zeros, 16 KiB of random bytes, 8 KiB of text: one high-entropy region at [0x2000, 0x6000)."""
    return write(tmp_path, "packed.bin", bytes(8192) + noise(16384) + text(8192))


@pytest.fixture
def two_blobs(tmp_path):
    """Two random blobs separated by zeros: two regions."""
    return write(tmp_path, "two.bin", bytes(4096) + noise(8192, 2) + bytes(8192) + noise(8192, 3) + bytes(4096))


# -- ToolSpec / manifest validity ------------------------------------------------------------------------------


def test_toolspecs_are_valid_and_match_the_manifest():
    names = [spec.name for spec in byte_atlas.TOOLS]
    assert names == [REGIONS, ENTROPY, PAIRS, PIXEL]
    for spec in byte_atlas.TOOLS:
        assert isinstance(spec, ToolSpec) and spec.plugin == "byte-atlas"
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) == set(spec.data_schema["properties"])
        assert spec.input_schema["additionalProperties"] is False
        assert spec.bn_sources == ()
        assert len(spec.name) <= 40
    assert {spec.name: spec.requirement for spec in byte_atlas.TOOLS} == {
        REGIONS: "raw_bytes", ENTROPY: "raw_bytes", PAIRS: "raw_bytes", PIXEL: "none"}
    with open(MANIFEST, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    fragment = json.loads(raw.decode("utf-8"))
    assert fragment["plugin_id"] == byte_atlas.PLUGIN_ID and fragment["package"] == byte_atlas.PACKAGE
    assert [(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]] == [
        (spec.name, spec.requirement, spec.bn_sources) for spec in byte_atlas.TOOLS]


def test_missing_plugin_still_lists_the_tools(registry, tiny_pe):
    for name in RAW_TOOLS:
        assert registry.get(name) is not None
        assert registry.dispatch(name, {"path": tiny_pe})["error"]["code"] == "plugin_unavailable"
    assert registry.dispatch(PIXEL, {"length": 10, "x": 0, "y": 0})["error"]["code"] == "plugin_unavailable"


# -- find_regions ------------------------------------------------------------------------------------------------


def test_find_regions_locates_the_random_blob(registry_ba, packed):
    result = registry_ba.dispatch(REGIONS, {"path": packed})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["file"]["size"] == 32768 and data["file"]["format"] == "raw"
    assert data["range"] == {"file_offset": 0, "length": 32768, "end_offset": 32768}
    assert data["blocks"] == 32 and data["exhaustive"] is True
    params = data["parameters"]
    assert params["block"] == 1024 and params["threshold"] == 7.2 and params["relative"] is True
    assert 7.0 < params["threshold_bits_per_byte"] < 7.2  # 7.2 * 7.81 / 8
    (region,) = data["regions"]["items"]
    # the rising edge next to zero padding is exact; the falling edge into text is placed within a window
    assert region["file_offset"] == 0x2000 and abs(region["end_offset"] - 0x6000) <= 64
    assert 7.7 < region["mean_entropy"] <= region["peak_entropy"] <= 8.0
    stats = region["randomness"]
    assert stats["bytes_tested"] == region["length"] and stats["sampled"] is False
    assert stats["verdict"].startswith("likely encrypted or random") and 0.01 < stats["p_value"] < 0.99
    assert abs(stats["serial_correlation"]) < 0.05
    assert data["summary"] == {"regions": 1, "high_entropy_bytes": region["length"],
                               "high_entropy_fraction": region["length"] / 32768}
    assert result["meta"]["truncated"] is False and result["meta"]["bytes_read"] == 32768
    assert result["warnings"] == []


def test_find_regions_pages_the_regions(registry_ba, two_blobs):
    result = registry_ba.dispatch(REGIONS, {"path": two_blobs, "limit": 1})
    page = result["data"]["regions"]
    assert page["total"] == 2 and page["returned"] == 1 and page["next_offset"] == 1
    assert page["items"][0]["file_offset"] == 4096
    assert result["meta"]["truncated"] is True and result["data"]["exhaustive"] is True
    second = registry_ba.dispatch(REGIONS, {"path": two_blobs, "offset": 1, "limit": 1})["data"]["regions"]
    assert second["items"][0]["file_offset"] == 4096 + 8192 + 8192 and second["next_offset"] is None


def test_find_regions_reports_the_core_cap(registry_ba, two_blobs):
    result = registry_ba.dispatch(REGIONS, {"path": two_blobs, "max_regions": 1})
    assert result["ok"] is True
    assert result["data"]["exhaustive"] is False and result["data"]["summary"]["regions"] == 1
    assert result["meta"]["truncated"] is True
    assert any("more than max_regions (1)" in item for item in result["warnings"])


def test_find_regions_merge_gap_joins_runs(registry_ba, tmp_path):
    path = write(tmp_path, "gap.bin", noise(8192, 4) + bytes(1024) + noise(8192, 5))
    split = registry_ba.dispatch(REGIONS, {"path": path})["data"]["summary"]["regions"]
    merged = registry_ba.dispatch(REGIONS, {"path": path, "merge_gap": 2})["data"]
    assert split == 2 and merged["summary"]["regions"] == 1 and merged["parameters"]["merge_gap"] == 2


def test_find_regions_scans_a_range_with_absolute_offsets(registry_ba, two_blobs):
    second_blob = 4096 + 8192 + 8192
    result = registry_ba.dispatch(REGIONS, {"path": two_blobs, "file_offset": second_blob - 2048, "length": 12288})
    data = result["data"]
    assert data["range"] == {"file_offset": second_blob - 2048, "length": 12288, "end_offset": second_blob + 10240}
    (region,) = data["regions"]["items"]
    assert region["file_offset"] == second_blob and region["length"] == 8192


def test_range_errors_and_clipping(registry_ba, packed):
    past = registry_ba.dispatch(REGIONS, {"path": packed, "file_offset": 32768})
    assert past["error"]["code"] == "invalid_input" and "past the end" in past["error"]["message"]
    clipped = registry_ba.dispatch(ENTROPY, {"path": packed, "file_offset": 32000, "length": 10_000})
    assert clipped["ok"] is True and clipped["data"]["range"]["length"] == 768
    assert any("clipped to the end of the file" in item for item in clipped["warnings"])


def test_find_regions_on_the_bundled_pe(registry_ba, tiny_pe):
    result = registry_ba.dispatch(REGIONS, {"path": tiny_pe})
    assert result["ok"] is True, result["error"]
    assert result["data"]["file"]["format"] == "pe" and result["data"]["regions"]["total"] == 0
    assert result["data"]["summary"]["high_entropy_fraction"] == 0


def test_truncated_input_is_analysed_honestly(registry_ba, tmp_path, tiny_pe):
    with open(tiny_pe, "rb") as handle:
        head = handle.read()[:100]
    path = write(tmp_path, "truncated.exe", head)
    result = registry_ba.dispatch(REGIONS, {"path": path})
    assert result["ok"] is True and result["data"]["regions"]["total"] == 0
    assert any("shorter than one block" in item for item in result["warnings"])
    entropy = registry_ba.dispatch(ENTROPY, {"path": path})
    assert entropy["ok"] is True and entropy["data"]["randomness"]["verdict"] == "too short to tell"
    assert len(entropy["data"]["profile"]["columns"]) == 64


@pytest.mark.parametrize("name", RAW_TOOLS)
def test_empty_file_is_unsupported(registry_ba, tmp_path, name):
    result = registry_ba.dispatch(name, {"path": write(tmp_path, "empty.bin", b"")})
    assert result["ok"] is False and result["data"] is None
    assert result["error"]["code"] == "unsupported_binary" and "is empty" in result["error"]["message"]


def test_garbage_is_reported_as_random_data(registry_ba, tmp_path):
    """Byte Atlas has no wrong format: random bytes named .exe are one encrypted-looking region."""
    result = registry_ba.dispatch(REGIONS, {"path": write(tmp_path, "garbage.exe", noise(8192, 9))})
    assert result["ok"] is True
    (region,) = result["data"]["regions"]["items"]
    assert (region["file_offset"], region["length"]) == (0, 8192)
    assert region["randomness"]["verdict"].startswith("likely encrypted or random")


@pytest.mark.parametrize(
    "arguments, where",
    [
        ({"threshold": 9}, "$.threshold"),
        ({"block": 10}, "$.block"),
        ({"merge_gap": 65}, "$.merge_gap"),
        ({"max_regions": 0}, "$.max_regions"),
        ({"limit": 1.0}, "$.limit"),
        ({"offset": 100_001}, "$.offset"),
        ({"offset": 2 ** 64}, "$.offset"),
        ({"bogus": 1}, "$"),
    ],
)
def test_find_regions_rejects_bad_arguments(registry_ba, packed, arguments, where):
    result = registry_ba.dispatch(REGIONS, {"path": packed, **arguments})
    assert result["error"]["code"] == "invalid_input" and where in result["error"]["message"]


def test_wrong_path_errors_come_from_the_loader(registry_ba, tmp_path):
    result = registry_ba.dispatch(REGIONS, {"path": str(tmp_path / "missing.bin")})
    assert result["error"]["code"] == "file_not_found"


# -- compute_entropy -------------------------------------------------------------------------------------------


def test_compute_entropy_of_mixed_content(registry_ba, packed):
    result = registry_ba.dispatch(ENTROPY, {"path": packed, "columns": 4})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    classes = data["byte_classes"]
    assert sum(item["count"] for item in classes.values()) == 32768
    assert classes["printable"]["count"] >= 8192 and classes["zero"]["count"] >= 8192
    assert math.isclose(sum(item["fraction"] for item in classes.values()), 1.0)
    entropy = data["entropy"]
    assert 0 < entropy["bits_per_byte"] < 8 and entropy["max_bits_per_byte"] == 8.0
    assert 7.99 < entropy["expected_random_bits_per_byte"] <= 8.0
    assert data["randomness"]["verdict"].startswith("likely compressed")  # zeros and text: far from uniform
    columns = data["profile"]["columns"]
    assert data["profile"]["block"] == 1024 and len(columns) == 4
    assert [(c["file_offset"], c["end_offset"]) for c in columns] == [
        (0, 8192), (8192, 16384), (16384, 24576), (24576, 32768)]
    assert columns[0]["high"] == 0.0 and columns[1]["low"] > 7.7 and columns[2]["mean"] > 7.7
    assert 4.0 < columns[3]["mean"] < 5.0  # English text
    assert result["warnings"] == [] and result["meta"]["truncated"] is False


def test_whole_range_entropy_is_counted_in_steps_with_the_core_value(registry_ba, monkeypatch):
    """Counting in steps releases the GIL between them and gives exactly the core's value."""
    from bn_orchestrator.adapters.base import CallContext
    from bn_orchestrator.config import Config
    from bn_orchestrator.errors import DeadlineExceededError

    entropy = plugins.import_core("byte-atlas", "byte_atlas", "entropy")
    monkeypatch.setattr(byte_atlas, "_HISTOGRAM_STEP", 4096)
    ctx = CallContext(ENTROPY, "raw_bytes", Config())
    for data in (noise(20_000), bytes(10_000) + text(9_999), b"\x41" * 12_345, noise(4096), b""):
        assert byte_atlas._shannon_entropy(entropy, data, ctx) == entropy.shannon_entropy(data)

    class OldCore:  # a core without the counting helpers is called on the whole range
        shannon_entropy = staticmethod(lambda data: 1.5)

    assert byte_atlas._shannon_entropy(OldCore(), noise(20_000), ctx) == 1.5
    expired = CallContext(ENTROPY, "raw_bytes", Config(), deadline=time.monotonic() - 1)
    with pytest.raises(DeadlineExceededError):
        byte_atlas._shannon_entropy(entropy, noise(20_000), expired)


def test_byte_classes_are_counted_in_steps_with_the_core_value(registry_ba, monkeypatch):
    """The byte classes of a whole range are counted in steps too, checking the deadline between them."""
    from bn_orchestrator.adapters.base import CallContext
    from bn_orchestrator.config import Config
    from bn_orchestrator.errors import DeadlineExceededError

    entropy = plugins.import_core("byte-atlas", "byte_atlas", "entropy")
    monkeypatch.setattr(byte_atlas, "_HISTOGRAM_STEP", 4096)
    ctx = CallContext(ENTROPY, "raw_bytes", Config())
    mixed = bytes(10_000) + text(9_999) + b"\xff" * 5_000 + noise(7_777)
    for data in (noise(20_000), mixed, memoryview(mixed)[123:20_123], b"\x41" * 12_345, noise(4096), b""):
        assert byte_atlas._class_histogram(entropy, data, ctx) == tuple(entropy.class_histogram(bytes(data)))
    expired = CallContext(ENTROPY, "raw_bytes", Config(), deadline=time.monotonic() - 1)
    with pytest.raises(DeadlineExceededError):
        byte_atlas._class_histogram(entropy, noise(20_000), expired)


def test_compute_entropy_never_classifies_a_whole_large_range_in_one_call(registry_ba, tmp_path, monkeypatch):
    """compute_entropy classifies at most _HISTOGRAM_STEP bytes per core call, with the exact class counts."""
    monkeypatch.setattr(byte_atlas, "_HISTOGRAM_STEP", 4096)
    content = bytes(10_000) + text(9_999) + b"\xff" * 5_000 + noise(7_777)
    path = write(tmp_path, "classes.bin", content)
    real = plugins.import_core("byte-atlas", "byte_atlas", "entropy")
    sizes = []

    def class_histogram(data):
        sizes.append(len(data))
        return real.class_histogram(data)

    with_stand_in(monkeypatch, "entropy", class_histogram=class_histogram)
    result = registry_ba.dispatch(ENTROPY, {"path": path, "file_offset": 1})
    assert result["ok"] is True, result["error"]
    expected = real.class_histogram(content[1:])
    assert [result["data"]["byte_classes"][key]["count"] for key in byte_atlas.CLASS_KEYS] == list(expected)
    assert sizes and max(sizes) <= 4096 and sum(sizes) == len(content) - 1


def test_compute_entropy_of_random_and_constant_data(registry_ba, tmp_path):
    random_data = registry_ba.dispatch(ENTROPY, {"path": write(tmp_path, "r.bin", noise(65536, 7))})["data"]
    assert random_data["entropy"]["bits_per_byte"] > 7.99 and random_data["entropy"]["relative_score"] > 7.99
    assert random_data["randomness"]["verdict"].startswith("likely encrypted or random")
    zeros = registry_ba.dispatch(ENTROPY, {"path": write(tmp_path, "z.bin", bytes(5000))})["data"]
    assert zeros["entropy"]["bits_per_byte"] == 0.0 and zeros["entropy"]["relative_score"] == 0.0
    assert zeros["byte_classes"]["zero"] == {"count": 5000, "fraction": 1.0}
    assert zeros["randomness"]["serial_correlation"] is None


def test_compute_entropy_profile_of_a_range(registry_ba, tmp_path):
    path = write(tmp_path, "s.bin", bytes(100) + noise(3000, 8) + bytes(100))
    result = registry_ba.dispatch(ENTROPY, {"path": path, "file_offset": 100, "length": 3000, "block": 16,
                                            "columns": 3})
    columns = result["data"]["profile"]["columns"]
    assert [(c["file_offset"], c["end_offset"]) for c in columns] == [(100, 1100), (1100, 2100), (2100, 3100)]
    # 16-byte blocks of noise score about 3.8 bits; the trailing 8-byte block (3000 = 187 * 16 + 8) at most 3.0
    assert all(column["low"] >= 3.0 for column in columns) and columns[0]["low"] > 3.0


def test_compute_entropy_shrinks_the_profile_for_short_ranges(registry_ba, tmp_path):
    result = registry_ba.dispatch(ENTROPY, {"path": write(tmp_path, "t.bin", b"AB"), "columns": 8})
    assert len(result["data"]["profile"]["columns"]) == 2
    assert any("2 columns instead of 8" in item for item in result["warnings"])
    assert result["data"]["entropy"]["bits_per_byte"] == 1.0


def test_compute_entropy_profile_spans_several_pieces(registry_ba, tmp_path, monkeypatch):
    monkeypatch.setattr(byte_atlas, "_PROFILE_PIECE", 1024)
    path = write(tmp_path, "p.bin", noise(4096, 10) + bytes(4096))
    columns = registry_ba.dispatch(ENTROPY, {"path": path, "block": 512, "columns": 2})["data"]["profile"]["columns"]
    assert columns[0]["low"] > 7.0 and columns[1]["high"] == 0.0


def test_compute_entropy_profile_merges_a_short_tail_like_the_plugin(registry_ba, tmp_path):
    """The plugin fills its chart from the region scan: a trailing block under half a block joins the one before."""
    path = write(tmp_path, "tail.bin", noise(2048, 12) + bytes(100))
    (column,) = registry_ba.dispatch(ENTROPY, {"path": path, "columns": 1})["data"]["profile"]["columns"]
    # blocks [0, 1024) and [1024, 2148): no 100-byte block of zeros scoring 0.0
    assert column["low"] > 7.0 and column["high"] < 8.0


def test_compute_entropy_profile_scan_errors_become_input_errors(registry_ba, packed, monkeypatch):
    def scan_source(*args, **kwargs):
        raise errors.InputError("block must be <= 16777216")

    errors = with_stand_in(monkeypatch, "regions", scan_source=scan_source)
    result = registry_ba.dispatch(ENTROPY, {"path": packed})
    assert result["error"]["code"] == "invalid_input" and "profile block" in result["error"]["message"]


def test_compute_entropy_profile_is_cancelled_inside_the_scan(registry_ba, tmp_path, monkeypatch):
    monkeypatch.setattr(byte_atlas, "_PROFILE_PIECE", 1024)
    event = threading.Event()
    real_import = plugins.import_core
    calls = []

    def fake(plugin_id, pkg, module=""):
        real = real_import(plugin_id, pkg, module)
        if module != "regions":
            return real

        def scan_source(reader, length, *, progress, **kwargs):
            def stop_after_first(done, total):
                calls.append(done)
                event.set()
                return progress(done, total)
            return real.scan_source(reader, length, progress=stop_after_first, **kwargs)

        return StandIn(real, scan_source=scan_source)

    monkeypatch.setattr(plugins, "import_core", fake)
    result = registry_ba.dispatch(ENTROPY, {"path": write(tmp_path, "c.bin", noise(65536, 13))}, cancel_event=event)
    assert result["error"]["code"] == "cancelled" and len(calls) == 1


# -- compute_byte_pairs ----------------------------------------------------------------------------------------


def test_compute_byte_pairs_counts_exactly(registry_ba, tmp_path):
    result = registry_ba.dispatch(PAIRS, {"path": write(tmp_path, "ab.bin", b"AB" * 500 + b"C")})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["pairs_counted"] == 1000 and data["distinct_pairs"] == 3 and data["peak_count"] == 500
    assert data["top_pairs"][0] == {"first": 0x41, "second": 0x42, "pair_hex": "4142", "count": 500, "fraction": 0.5}
    assert data["top_pairs"][1]["pair_hex"] == "4241" and data["top_pairs"][1]["count"] == 499
    assert data["top_pairs"][2]["pair_hex"] == "4243" and len(data["top_pairs"]) == 3
    assert data["sampled"] is False and data["bytes_read"] == 1001
    image = data["image"]
    assert image["format"] == "png" and image["size"] > 0 and len(image["sha256"]) == 64
    assert result["warnings"] == []


def test_compute_byte_pairs_samples_long_ranges(registry_ba, tmp_path):
    result = registry_ba.dispatch(PAIRS, {"path": write(tmp_path, "n.bin", noise(65536, 11)), "max_bytes": 4096})
    data = result["data"]
    assert data["sampled"] is True and data["bytes_read"] == 4096
    assert data["distinct_pairs"] > 3000 and len(data["top_pairs"]) == 10
    assert any("evenly spaced samples" in item for item in result["warnings"])


def test_compute_byte_pairs_of_a_single_byte(registry_ba, tmp_path):
    data = registry_ba.dispatch(PAIRS, {"path": write(tmp_path, "one.bin", b"\x90")})["data"]
    assert data["pairs_counted"] == 0 and data["top_pairs"] == [] and data["distinct_fraction"] == 0


# -- resolve_pixel ---------------------------------------------------------------------------------------------


def test_resolve_pixel_both_ways(registry_ba):
    result = registry_ba.dispatch(PIXEL, {"length": 1000, "order": 2, "x": 0, "y": 0})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["layout"] == {"order": 2, "side": 4, "length": 1000, "bytes_per_pixel": 63, "pixels_used": 16,
                              "capacity": 16}
    assert data["source_range"] == {"start": 0, "end": 63, "empty": False}
    assert data["tile"] == {"x": 0, "y": 0, "size": 1, "start": 0, "end": 63}
    located = registry_ba.dispatch(PIXEL, {"length": 1000, "order": 2, "source_offset": 999})["data"]
    assert located["source_range"]["start"] <= 999 < located["source_range"]["end"]
    back = registry_ba.dispatch(PIXEL, {"length": 1000, "order": 2, **located["pixel"]})["data"]
    assert back["source_range"] == located["source_range"]


def test_resolve_pixel_default_order_and_tiles(registry_ba):
    data = registry_ba.dispatch(PIXEL, {"length": 1 << 20, "x": 511, "y": 0})["data"]
    assert data["layout"]["side"] == 512 and data["layout"]["bytes_per_pixel"] == 4
    assert data["tile"]["size"] == 32 and data["tile"]["x"] == 480
    assert data["tile"]["start"] <= data["source_range"]["start"] < data["tile"]["end"]


def test_resolve_pixel_past_the_data(registry_ba):
    result = registry_ba.dispatch(PIXEL, {"length": 3, "order": 2, "x": 3, "y": 0})
    assert result["ok"] is True and result["data"]["source_range"]["empty"] is True
    assert any("past the end of the data" in item for item in result["warnings"])


@pytest.mark.parametrize(
    "arguments, fragment",
    [
        ({"length": 10}, "either both x and y"),
        ({"length": 10, "x": 1}, "either both x and y"),
        ({"length": 10, "x": 1, "y": 1, "source_offset": 0}, "either both x and y"),
        ({"length": 10, "order": 2, "x": 4, "y": 0}, "rejected the pixel"),
        ({"length": 10, "source_offset": 10}, "rejected the source_offset"),
        ({"length": 0, "x": 0, "y": 0}, "$.length"),
    ],
)
def test_resolve_pixel_rejects_bad_requests(registry_ba, arguments, fragment):
    result = registry_ba.dispatch(PIXEL, arguments)
    assert result["error"]["code"] == "invalid_input" and fragment in result["error"]["message"]


# -- stand-in cores: cancellation and core error translation ---------------------------------------------------


class StandIn:
    """Wraps a real core module and overrides some of its functions."""

    def __init__(self, real, **overrides):
        self._real = real
        self.__dict__.update(overrides)

    def __getattr__(self, name):
        return getattr(self._real, name)


def with_stand_in(monkeypatch, module_name, **overrides):
    real_import = plugins.import_core

    def fake(plugin_id, pkg, module=""):
        real = real_import(plugin_id, pkg, module)
        return StandIn(real, **overrides) if module == module_name else real

    monkeypatch.setattr(plugins, "import_core", fake)
    return real_import("byte-atlas", "byte_atlas", "errors")


def test_core_cancellation_becomes_a_timeout(registry_ba, packed, monkeypatch):
    def scan_source(reader, length, *, progress, **kwargs):
        while progress(0, length) is not False:
            time.sleep(0.01)
        raise errors.Cancelled("operation cancelled")

    errors = with_stand_in(monkeypatch, "regions", scan_source=scan_source)
    result = registry_ba.dispatch(REGIONS, {"path": packed}, deadline=time.monotonic() + 0.3)
    assert result["error"]["code"] == "timeout"


def test_core_cancellation_becomes_cancelled(registry_ba, packed, monkeypatch):
    event = threading.Event()

    def randomness(reader, offset, length, *, progress, **kwargs):
        event.set()
        assert progress(0, length) is False
        raise errors.Cancelled("operation cancelled")

    errors = with_stand_in(monkeypatch, "statistics", randomness=randomness)
    result = registry_ba.dispatch(ENTROPY, {"path": packed}, cancel_event=event)
    assert result["error"]["code"] == "cancelled"


def test_core_errors_become_input_errors(registry_ba, packed, monkeypatch):
    def digraph_map_source(*args, **kwargs):
        raise errors.InputError("max_bytes must be >= 1, got 0")

    errors = with_stand_in(monkeypatch, "renderer", digraph_map_source=digraph_map_source)
    result = registry_ba.dispatch(PAIRS, {"path": packed})
    assert result["error"]["code"] == "invalid_input"
    assert result["error"]["message"] == ("the byte-atlas core rejected the byte-pair parameters: max_bytes must be "
                                          ">= 1, got 0")


def test_unexpected_core_failures_become_internal_errors(registry_ba, packed, monkeypatch):
    def shannon_entropy(*args, **kwargs):
        raise ZeroDivisionError("boom")

    with_stand_in(monkeypatch, "entropy", shannon_entropy=shannon_entropy)
    result = registry_ba.dispatch(ENTROPY, {"path": packed})
    assert result["ok"] is False and result["error"]["code"] == "internal_error"


# -- real system binaries (opt-in) -----------------------------------------------------------------------------

NOTEPAD = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "notepad.exe")
CMD = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "cmd.exe")


@requires_real_binaries
@pytest.mark.real_binaries
@pytest.mark.parametrize("target", [NOTEPAD, CMD])
def test_real_windows_binaries(plugin_registry, target):
    if not os.path.isfile(target):
        pytest.skip(f"{target} is not present on this machine")
    registry = plugin_registry("byte-atlas", allowed_roots=(os.path.dirname(target),))
    regions = registry.dispatch(REGIONS, {"path": target, "limit": 1000})
    assert regions["ok"] is True, regions["error"]
    data = regions["data"]
    assert data["file"]["format"] == "pe" and data["file"]["size"] > 4096
    assert data["exhaustive"] is True and 0.0 <= data["summary"]["high_entropy_fraction"] < 0.9
    for region in data["regions"]["items"]:
        assert 0 <= region["file_offset"] < region["end_offset"] <= data["file"]["size"]
        assert region["mean_entropy"] > 6.0
    entropy = registry.dispatch(ENTROPY, {"path": target})
    assert entropy["ok"] is True, entropy["error"]
    values = entropy["data"]
    assert 4.0 < values["entropy"]["bits_per_byte"] < 7.5  # code, data and resources, not packed
    assert values["byte_classes"]["zero"]["fraction"] > 0.05  # PE padding
    assert values["randomness"]["verdict"].startswith("likely compressed")  # far from uniform
    assert values["profile"]["columns"][0]["file_offset"] == 0
    pairs = registry.dispatch(PAIRS, {"path": target})
    assert pairs["ok"] is True, pairs["error"]
    assert pairs["data"]["top_pairs"][0]["pair_hex"] == "0000"  # zero padding dominates a PE image
    assert pairs["data"]["pairs_counted"] == values["range"]["length"] - 1
