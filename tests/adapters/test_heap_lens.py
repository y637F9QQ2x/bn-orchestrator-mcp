"""heap-lens adapter tests (need a heap-lens checkout: see the plugin_registry fixture).

The fixtures are synthetic glibc 2.35 x86-64 heap snapshots built here byte by byte, laid out the way glibc's
``malloc/malloc.c`` lays them out (independently of the plugin's own encoders), so the tests check that the real
core decodes them.  Tests that read system binaries are gated behind BN_ORCH_REAL_BINARIES.
"""

from __future__ import annotations

import os
import struct
import time
import types

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import heap_lens
from bn_orchestrator.adapters.base import StrictValidator, ToolSpec
from bn_orchestrator.manifest import load_fragments
from realbin import requires_real_binaries

HEAP = 0x555555559000
HEAP_SIZE = 0x3000
ARENA = 0x7FFFF7E19C80
MP = ARENA + 0x8A0
LIBC_SIZE = 0x1000
TCACHE_KEY = 0x6B2F1D0C4A3E5F71
BANNER = b"GNU C Library (Ubuntu GLIBC 2.35-0ubuntu3.8) stable release version 2.35.\n"

# chunk layout of the standard snapshot (offsets from HEAP)
TCACHE_CHUNK = HEAP
T1 = HEAP + 0x290
T2 = HEAP + 0x2B0
USED1 = HEAP + 0x2D0
UNSORTED = HEAP + 0x300
AFTER_UNSORTED = HEAP + 0x390
FAST = HEAP + 0x3B0
USED2 = HEAP + 0x3D0
TOP = HEAP + 0x410

# struct malloc_state of glibc 2.35 on x86-64
A_FASTBINS, A_TOP, A_BINS, A_BINMAP, A_NEXT, A_SYSTEM_MEM, ARENA_SIZE = 16, 96, 112, 2144, 2160, 2184, 2200

TOOL_NAMES = {
    "heap-lens.scan", "heap-lens.list_chunks", "heap-lens.scan_arenas", "heap-lens.decode_chunk",
    "heap-lens.identify_glibc", "heap-lens.decode_pointer", "heap-lens.scan_memory",
}


def protect(pos: int, ptr: int) -> int:
    return (pos >> 12) ^ ptr


class Image:
    def __init__(self, base: int, size: int) -> None:
        self.base = base
        self.buf = bytearray(size)

    def q(self, addr: int, value: int) -> None:
        struct.pack_into("<Q", self.buf, addr - self.base, value & (2**64 - 1))

    def w(self, addr: int, value: int) -> None:
        struct.pack_into("<H", self.buf, addr - self.base, value)

    def i(self, addr: int, value: int) -> None:
        struct.pack_into("<I", self.buf, addr - self.base, value)

    def chunk(self, addr: int, size: int, *, prev_inuse: bool = True, prev_size: int = 0, flags: int = 0) -> None:
        self.q(addr, prev_size)
        self.q(addr + 8, size | (1 if prev_inuse else 0) | flags)


def bin_header(index: int) -> int:
    return ARENA + A_BINS + (index - 1) * 16 - 16


def build_heap(*, top_size: int = HEAP_SIZE - 0x410) -> Image:
    heap = Image(HEAP, HEAP_SIZE)
    heap.chunk(TCACHE_CHUNK, 0x290)
    heap.chunk(T1, 0x20)
    heap.chunk(T2, 0x20)
    heap.chunk(USED1, 0x30)
    heap.buf[USED1 - HEAP + 0x10:USED1 - HEAP + 0x30] = b"A" * 0x20
    heap.chunk(UNSORTED, 0x90)
    heap.chunk(AFTER_UNSORTED, 0x20, prev_inuse=False, prev_size=0x90)
    heap.chunk(FAST, 0x20)
    heap.chunk(USED2, 0x40)
    heap.chunk(TOP, top_size)
    # tcache[0]: T1 -> T2, safe-linked, keys set by tcache_put
    tcache = TCACHE_CHUNK + 0x10
    heap.w(tcache, 2)
    heap.q(tcache + 128, T1 + 0x10)
    heap.q(T1 + 0x10, protect(T1 + 0x10, T2 + 0x10))
    heap.q(T1 + 0x18, TCACHE_KEY)
    heap.q(T2 + 0x10, protect(T2 + 0x10, 0))
    heap.q(T2 + 0x18, TCACHE_KEY)
    # fastbin[0]: FAST, unsorted bin: UNSORTED
    heap.q(FAST + 0x10, protect(FAST + 0x10, 0))
    heap.q(UNSORTED + 0x10, bin_header(1))
    heap.q(UNSORTED + 0x18, bin_header(1))
    return heap


def build_libc(*, next_arena: int = ARENA, with_mp: bool = True) -> Image:
    libc = Image(ARENA, LIBC_SIZE)
    libc.i(ARENA + 8, 1)  # have_fastchunks
    libc.q(ARENA + A_FASTBINS, FAST)
    libc.q(ARENA + A_TOP, TOP)
    for index in range(1, 128):
        header = bin_header(index)
        libc.q(ARENA + A_BINS + (index - 1) * 16, header)
        libc.q(ARENA + A_BINS + (index - 1) * 16 + 8, header)
    libc.q(ARENA + A_BINS, UNSORTED)
    libc.q(ARENA + A_BINS + 8, UNSORTED)
    libc.q(ARENA + A_NEXT, next_arena)
    libc.q(ARENA + A_NEXT + 16, 1)  # attached_threads
    libc.q(ARENA + A_SYSTEM_MEM, HEAP_SIZE)
    libc.q(ARENA + A_SYSTEM_MEM + 8, HEAP_SIZE)
    if with_mp:
        for offset, value in ((0, 0x20000), (16, 0x20000), (24, 8), (64, 0x10000), (96, HEAP), (104, 64),
                              (112, 0x408), (120, 7), (128, 0)):
            libc.q(MP + offset, value)
    start = MP + 0x100 - ARENA
    libc.buf[start:start + len(BANNER)] = BANNER
    return libc


def snapshot(heap: Image = None, libc: Image = None):
    """File bytes (heap mapping, then the libc data page with main_arena, mp_ and the banner) and its segments."""
    heap = heap or build_heap()
    libc = libc or build_libc()
    data = bytes(heap.buf) + bytes(libc.buf)
    segments = [
        {"address": hex(HEAP), "file_offset": 0, "size": len(heap.buf)},
        {"address": hex(ARENA), "file_offset": len(heap.buf), "size": len(libc.buf)},
    ]
    return data, segments


def write(tmp_path, name: str, data: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


@pytest.fixture
def reg(plugin_registry):
    return plugin_registry("heap-lens")


@pytest.fixture
def snap(tmp_path):
    data, segments = snapshot()
    return {"path": write(tmp_path, "heap.core", data), "segments": segments}


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


# ---------------------------------------------------------------------------
# specs and manifest
# ---------------------------------------------------------------------------

def test_tool_specs_are_valid():
    assert {spec.name for spec in heap_lens.TOOLS} == TOOL_NAMES
    for spec in heap_lens.TOOLS:
        assert isinstance(spec, ToolSpec)
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) <= set(spec.data_schema.get("properties", {})) | set(
            spec.data_schema["required"])
        assert len(spec.name) <= 40
    requirements = {spec.name: spec.requirement for spec in heap_lens.TOOLS}
    assert requirements["heap-lens.scan_memory"] == "bn_analysis"
    assert requirements["heap-lens.decode_pointer"] == "none"
    assert all(requirements[name] == "raw_bytes" for name in TOOL_NAMES - {"heap-lens.scan_memory",
                                                                          "heap-lens.decode_pointer"})


def test_manifest_lists_exactly_the_tools():
    fragment = next(item for item in load_fragments() if item["plugin_id"] == "heap-lens")
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in heap_lens.TOOLS}
    assert fragment["package"] == "heap_lens" and fragment["source"]["ref"] == "1.0.4"


def test_tools_are_listed_without_the_plugin(registry, tmp_path):
    for name in TOOL_NAMES:
        assert registry.get(name) is not None
    result = registry.dispatch("heap-lens.decode_pointer", {"value": "0x1234"})
    assert result["error"]["code"] == "plugin_unavailable"
    path = write(tmp_path, "x.bin", b"\x00" * 64)
    assert registry.dispatch("heap-lens.scan", {"path": path, "heap_start": 0})["error"]["code"] == "plugin_unavailable"


# ---------------------------------------------------------------------------
# heap-lens.scan
# ---------------------------------------------------------------------------

def test_scan_decodes_a_consistent_heap(reg, snap):
    result = reg.dispatch("heap-lens.scan", dict(snap, heap_start=hex(HEAP), main_arena=hex(ARENA),
                                                  mp_address=hex(MP)))
    data = ok(result)
    target = data["target"]
    assert target["glibc_version"] == "2.35" and target["glibc_source"].startswith("libc banner at file offset")
    assert target["ptrsize"] == 8 and target["minsize"] == 32 and target["safe_linking"] is True
    assert data["arena"]["address"] == hex(ARENA) and data["arena"]["kind"] == "main"
    assert data["arena"]["top"] == hex(TOP) and data["arena"]["ring"] == [hex(ARENA)]
    assert data["arena"]["ring_status"] == "ok" and data["arena"]["system_mem"] == hex(HEAP_SIZE)
    assert data["tcache"]["address"] == hex(TCACHE_CHUNK + 0x10) and data["tcache"]["bins"] == 64
    assert data["tcache"]["key"] == hex(TCACHE_KEY) and data["tcache"]["tcache_count"] == 7
    assert data["mp"]["address"] == hex(MP) and data["mp"]["values"]["sbrk_base"] == hex(HEAP)
    lists = {item["label"]: item for item in data["free_lists"]}
    assert lists["tcache[0]"]["chunks"] == [hex(T1), hex(T2)] and lists["tcache[0]"]["count"] == 2
    assert lists["fastbin[0]"]["chunks"] == [hex(FAST)] and lists["fastbin[0]"]["size_class"] == "0x20"
    assert lists["unsorted"]["chunks"] == [hex(UNSORTED)] and lists["unsorted"]["status"] == "ok"
    assert data["heap"]["chunk_count"] == 9 and data["heap"]["walk_status"] == "top"
    assert data["chunk_states"] == {"in_use": 4, "free": 4, "top": 1, "fencepost": 0, "mmapped": 0, "unknown": 0}
    assert data["counts"]["errors"] == 0 and data["issues"]["total"] == data["counts"]["issues"]
    assert data["memory"]["mapped_bytes"] == HEAP_SIZE + LIBC_SIZE
    assert result["meta"]["inputs"][0]["format"] == "raw" and result["meta"]["truncated"] is False


def test_scan_reports_corruption_and_pages_issues(reg, tmp_path):
    data, segments = snapshot(heap=build_heap(top_size=0xFFFFFFFFFFFFFF00))  # House of Force
    path = write(tmp_path, "force.core", data)
    full = ok(reg.dispatch("heap-lens.scan", {"path": path, "segments": segments, "heap_start": hex(HEAP),
                                               "main_arena": hex(ARENA)}))
    kinds = {item["kind"] for item in full["issues"]["items"]}
    assert "corrupted_top_size" in kinds and full["counts"]["errors"] >= 1
    paged = reg.dispatch("heap-lens.scan", {"path": path, "segments": segments, "heap_start": hex(HEAP),
                                             "main_arena": hex(ARENA), "limit": 1})
    assert paged["data"]["issues"]["returned"] == 1 and paged["data"]["issues"]["total"] > 1
    assert paged["meta"]["truncated"] is True


def test_scan_heap_only_dump_mapped_at_base(reg, tmp_path):
    path = write(tmp_path, "heap.bin", bytes(build_heap().buf))
    result = reg.dispatch("heap-lens.scan", {"path": path, "base": hex(HEAP), "heap_start": hex(HEAP),
                                             "glibc_version": "2.35", "safe_linking": "on"})
    data = ok(result)
    assert data["arena"] is None and data["target"]["glibc_source"] == "argument glibc_version"
    assert data["target"]["safe_linking_source"] == "setting"
    assert any("no arena given" in note for note in data["notes"])
    assert data["heap"]["walk_status"] == "end"


def test_scan_without_a_version_string_warns(reg, tmp_path):
    path = write(tmp_path, "heap.bin", bytes(build_heap().buf))
    result = reg.dispatch("heap-lens.scan", {"path": path, "base": HEAP, "heap_start": HEAP})
    ok(result)
    assert any("no glibc version string" in item for item in result["warnings"])


def test_scan_truncated_snapshot(reg, tmp_path):
    data = bytes(build_heap().buf)[:0x3D4]  # cut inside the header of USED2
    path = write(tmp_path, "cut.bin", data)
    result = reg.dispatch("heap-lens.scan", {"path": path, "base": hex(HEAP), "heap_start": hex(HEAP),
                                             "glibc_version": "2.35"})
    out = ok(result)
    assert out["heap"]["walk_status"] == "truncated"
    assert "heap_truncated" in {item["kind"] for item in out["issues"]["items"]}


def test_scan_segments_beyond_the_file(reg, snap):
    segments = [{"address": hex(HEAP), "file_offset": 0, "size": HEAP_SIZE + LIBC_SIZE + 1}]
    result = reg.dispatch("heap-lens.scan", {"path": snap["path"], "segments": segments, "heap_start": hex(HEAP)})
    assert result["error"]["code"] == "invalid_input" and "segments[0]" in result["error"]["message"]


def test_scan_overlapping_segments_that_disagree(reg, snap):
    segments = [{"address": hex(HEAP), "file_offset": 0, "size": 0x100},
                {"address": hex(HEAP + 0x10), "file_offset": 0x100, "size": 0x100}]
    result = reg.dispatch("heap-lens.scan", {"path": snap["path"], "segments": segments, "heap_start": hex(HEAP)})
    assert result["error"]["code"] == "invalid_input" and "memory mapping is invalid" in result["error"]["message"]


def test_segments_mapping_the_file_many_times_hit_the_limit(reg, snap, monkeypatch):
    size = HEAP_SIZE + LIBC_SIZE
    aliases = [{"address": hex((index + 1) << 40), "file_offset": 0, "size": size} for index in range(4)]
    monkeypatch.setattr(heap_lens, "MAX_REMAPPED_BYTES", 2 * size)
    within = reg.dispatch("heap-lens.decode_chunk", {"path": snap["path"], "segments": aliases[:3],
                                                     "address": hex(1 << 40), "glibc_version": "2.35"})
    assert within["ok"] is True, within["error"]
    for tool, extra in (("heap-lens.scan", {"heap_start": hex(1 << 40)}),
                        ("heap-lens.decode_chunk", {"address": hex(1 << 40), "glibc_version": "2.35"})):
        result = reg.dispatch(tool, dict({"path": snap["path"], "segments": aliases}, **extra))
        assert result["error"]["code"] == "limit_exceeded", result
        assert result["error"]["details"]["mapped_bytes"] == 4 * size


def test_scan_empty_file(reg, tmp_path):
    result = reg.dispatch("heap-lens.scan", {"path": write(tmp_path, "empty.bin", b""), "heap_start": 0})
    assert result["error"]["code"] == "unsupported_binary" and "is empty" in result["error"]["message"]


def test_scan_refuses_executables(reg, tiny_pe, tmp_path):
    result = reg.dispatch("heap-lens.scan", {"path": tiny_pe, "heap_start": 0})
    assert result["error"]["code"] == "unsupported_binary"
    assert "Windows PE image" in result["error"]["message"]
    macho = write(tmp_path, "a.macho", struct.pack("<IiiIIIII", 0xFEEDFACF, 0x01000007, 3, 2, 0, 0, 0, 0))
    assert reg.dispatch("heap-lens.scan", {"path": macho, "heap_start": 0})["error"]["code"] == "unsupported_binary"


def test_scan_garbage_is_analysis_failed(reg, tmp_path):
    path = write(tmp_path, "garbage.bin", bytes(range(1, 256)) * 16)
    result = reg.dispatch("heap-lens.scan", {"path": path, "base": hex(HEAP), "heap_start": hex(HEAP)})
    assert result["error"]["code"] == "analysis_failed"
    assert "decodes as a glibc heap" in result["error"]["message"]


def random_bytes(size: int) -> bytes:
    import random
    return random.Random(1234).randbytes(size)


def test_scan_random_bytes_as_arena_or_tcache_is_analysis_failed(reg, tmp_path):
    path = write(tmp_path, "random.bin", random_bytes(0x10000))
    arena = reg.dispatch("heap-lens.scan", {"path": path, "base": "0x1000", "arena_address": "0x1000"})
    assert arena["error"]["code"] == "analysis_failed" and "so it is not an arena" in arena["error"]["message"]
    tcache = reg.dispatch("heap-lens.scan", {"path": path, "base": "0x1000", "tcache_address": "0x1010"})
    assert tcache["error"]["code"] == "analysis_failed" and "so it is not a tcache" in tcache["error"]["message"]
    arenas = reg.dispatch("heap-lens.scan_arenas", {"path": path, "base": "0x1000", "main_arena": "0x1000"})
    assert arenas["error"]["code"] == "analysis_failed" and "self-linked empty bins" in arenas["error"]["message"]


def test_scan_arena_with_a_mapped_top_counts_as_decoded(reg, tmp_path):
    image = Image(0x10000, 0x1000)
    image.q(0x10000 + A_TOP, 0x10800)  # no self-linked bins, but top points into the snapshot
    path = write(tmp_path, "arena.bin", bytes(image.buf))
    result = reg.dispatch("heap-lens.scan", {"path": path, "base": "0x10000", "arena_address": "0x10000",
                                             "glibc_version": "2.35"})
    assert ok(result)["arena"]["layout_score"] == 0
    assert any("self-linked empty bins" in item for item in result["warnings"])


def test_scan_tcache_without_a_heap_walk(reg, tmp_path):
    path = write(tmp_path, "heap.bin", bytes(build_heap().buf))
    data = ok(reg.dispatch("heap-lens.scan", {"path": path, "base": hex(HEAP), "tcache_address": hex(HEAP + 0x10),
                                              "glibc_version": "2.35"}))
    assert data["heap"]["walk_status"] is None and data["free_lists"][0]["chunks"] == [hex(T1), hex(T2)]


def test_scan_arenas_uninitialised_main_arena(reg, tmp_path):
    path = write(tmp_path, "zeros.bin", bytes(0x1000))
    result = reg.dispatch("heap-lens.scan_arenas", {"path": path, "base": "0x10000", "main_arena": "0x10000"})
    assert result["error"]["code"] == "analysis_failed" and "not initialised" in result["error"]["message"]


def test_scan_unreadable_arena_and_tcache_is_analysis_failed(reg, tmp_path):
    path = write(tmp_path, "zeros.bin", bytes(0x100))
    result = reg.dispatch("heap-lens.scan", {"path": path, "base": hex(HEAP), "tcache_address": hex(HEAP + 0xF0),
                                             "arena_address": hex(HEAP)})
    assert result["error"]["code"] == "analysis_failed"
    assert "tcache" in result["error"]["message"]


def test_scan_uninitialised_arena_and_no_chunk_is_analysis_failed(reg, tmp_path):
    path = write(tmp_path, "zeros.bin", bytes(0x1000))
    result = reg.dispatch("heap-lens.scan", {"path": path, "base": hex(HEAP), "heap_start": hex(HEAP + 0x900),
                                             "arena_address": hex(HEAP)})
    assert result["error"]["code"] == "analysis_failed" and "not initialised" in result["error"]["message"]


def test_scan_with_an_unreadable_arena_still_walks_the_heap(reg, tmp_path):
    path = write(tmp_path, "heap.bin", bytes(build_heap().buf))
    data = ok(reg.dispatch("heap-lens.scan", {"path": path, "base": hex(HEAP), "heap_start": hex(HEAP),
                                              "arena_address": "0x1000", "glibc_version": "2.35"}))
    assert data["arena"]["readable"] is False and data["arena"]["top"] is None
    assert "arena_unreadable" in {item["kind"] for item in data["issues"]["items"]}


def test_scan_caps_notes_and_regions(reg, snap, monkeypatch):
    monkeypatch.setattr(heap_lens, "MAX_NOTES", 1)
    monkeypatch.setattr(heap_lens, "MAX_HEAP_REGIONS", 0)
    result = reg.dispatch("heap-lens.scan", dict(snap, heap_start=hex(HEAP), main_arena=hex(ARENA)))
    data = ok(result)
    assert len(data["notes"]) == 1 and data["heap"]["regions"] == [] and result["meta"]["truncated"] is True
    assert any("heap regions are listed" in item for item in result["warnings"])


def test_state_kinds():
    assert [heap_lens._state_kind(state) for state in (
        "top", "fencepost", "free: tcache[0]", "free (in no walked bin)", "in use", "mmapped",
        "unknown (next header unreadable)")] == ["top", "fencepost", "free", "free", "in_use", "mmapped", "unknown"]


def test_scan_argument_errors(reg, snap):
    nothing = reg.dispatch("heap-lens.scan", {"path": snap["path"], "segments": snap["segments"]})
    assert nothing["error"]["code"] == "invalid_input" and "nothing to analyse" in nothing["error"]["message"]
    unmapped = reg.dispatch("heap-lens.scan", dict(snap, heap_start="0x1000"))
    assert unmapped["error"]["code"] == "invalid_input" and "not inside the mapped snapshot" in unmapped["error"]["message"]
    page = reg.dispatch("heap-lens.scan", dict(snap, heap_start=hex(HEAP), page_size=5000))
    assert page["error"]["code"] == "invalid_input" and "invalid analysis options" in page["error"]["message"]
    heap_max = reg.dispatch("heap-lens.scan", dict(snap, heap_start=hex(HEAP), heap_max_size=0x10001))
    assert heap_max["error"]["code"] == "invalid_input"
    schema = reg.dispatch("heap-lens.scan", dict(snap, heap_start=hex(HEAP), glibc_version="3.0"))
    assert schema["error"]["code"] == "invalid_input"
    small = reg.dispatch("heap-lens.scan", dict(snap, heap_start=hex(HEAP), ptrsize=4))
    assert small["error"]["code"] == "invalid_input"


def test_default_alignment_follows_the_plugin():
    pick = heap_lens._default_alignment
    assert pick("", 8, (2, 35)) == (16, "default: twice the pointer size")
    assert pick("x86_64", 8, (2, 35))[0] == 16 and pick("", 4, (2, 35))[0] == 8
    assert pick("x86", 4, (2, 35))[0] == 16 and pick("x86", 4, (2, 25))[0] == 8
    assert pick("ppc", 4, (2, 26))[0] == 16 and pick("ppc64", 4, (2, 26))[0] == 8 and pick("ppc", 4, (2, 24))[0] == 8
    assert pick("rv32gc", 4, (2, 20))[0] == 16 and pick("armv7", 4, (2, 35))[0] == 8


def test_scan_architecture_picks_the_alignment(reg, tmp_path):
    path = write(tmp_path, "heap32.bin", bytes(0x100))
    result = reg.dispatch("heap-lens.decode_chunk", {"path": path, "base": "0x1000", "address": "0x1000", "ptrsize": 4,
                                                     "architecture": "x86", "glibc_version": "2.35"})
    assert ok(result)["target"]["malloc_alignment"] == 16
    # i386 glibc 2.26+: MALLOC_ALIGNMENT 16, so the first chunk of a heap at 0x1000 is at 0x1008
    heap32 = bytes(8) + struct.pack("<II", 0, 0x21) + bytes(0x18) + struct.pack("<II", 0, 0x101) + bytes(0xF8)
    relayed_x86 = relayed(address_size=4, architecture="x86", regions=[{"address": "0x1000", "data_hex": heap32.hex()}],
                          symbols=[], strings=[])
    data = ok(reg.dispatch("heap-lens.scan_memory", {"analysis": relayed_x86, "heap_start": "0x1000",
                                                     "glibc_version": "2.35"}))
    assert data["target"]["malloc_alignment"] == 16 and data["target"]["minsize"] == 16
    assert data["heap"]["chunk_count"] == 2


def test_versions_outside_the_modelled_range_warn(reg, snap):
    result = reg.dispatch("heap-lens.scan", dict(snap, heap_start=hex(HEAP), main_arena=hex(ARENA),
                                                 glibc_version="2.10"))
    ok(result)
    assert any("outside the releases whose heap layouts are modelled" in item for item in result["warnings"])
    banner = relayed(strings=[{"address": "0x1000", "value": "GNU C Library stable release version 2.99."}])
    result = reg.dispatch("heap-lens.scan_memory", {"analysis": banner, "heap_start": hex(HEAP)})
    assert ok(result)["target"]["requested_glibc_version"] == "2.99"
    assert any("glibc 2.99 (libc banner" in item for item in result["warnings"])


def test_scan_elf_without_segments_warns(reg, tmp_path):
    elf = b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack("<HHI", 4, 62, 1) + bytes(40)
    heap = bytes(build_heap().buf)
    path = write(tmp_path, "core.elf", elf + bytes(0x100 - len(elf)) + heap)
    result = reg.dispatch("heap-lens.scan", {"path": path, "base": hex(HEAP - 0x100), "heap_start": hex(HEAP),
                                             "glibc_version": "2.35"})
    ok(result)
    assert any("ELF file mapped as raw bytes" in item for item in result["warnings"])


def test_scan_warns_about_an_implausible_arena(reg, tmp_path):
    heap = build_heap()
    filler = TOP + 0x10
    heap.buf[filler - HEAP:filler - HEAP + 0x1000] = b"\x41" * 0x1000
    data, segments = snapshot(heap=heap)
    path = write(tmp_path, "odd.core", data)
    result = reg.dispatch("heap-lens.scan", {"path": path, "segments": segments, "heap_start": hex(HEAP),
                                             "arena_address": hex(filler)})
    ok(result)
    assert any("self-linked empty bins" in item for item in result["warnings"])


# ---------------------------------------------------------------------------
# heap-lens.list_chunks
# ---------------------------------------------------------------------------

def test_list_chunks(reg, snap):
    data = ok(reg.dispatch("heap-lens.list_chunks", dict(snap, heap_start=hex(HEAP), main_arena=hex(ARENA))))
    chunks = data["chunks"]["items"]
    assert [item["address"] for item in chunks] == [hex(a) for a in (TCACHE_CHUNK, T1, T2, USED1, UNSORTED,
                                                                         AFTER_UNSORTED, FAST, USED2, TOP)]
    by_addr = {item["address"]: item for item in chunks}
    assert by_addr[hex(T1)]["state_kind"] == "free" and by_addr[hex(T1)]["free_lists"] == ["tcache[0]"]
    assert by_addr[hex(UNSORTED)]["free_lists"] == ["unsorted"] and by_addr[hex(UNSORTED)]["size"] == "0x90"
    assert by_addr[hex(AFTER_UNSORTED)]["flags"] == [] and by_addr[hex(AFTER_UNSORTED)]["prev_size"] == "0x90"
    assert by_addr[hex(TOP)]["state_kind"] == "top" and by_addr[hex(USED1)]["state_kind"] == "in_use"
    assert by_addr[hex(TCACHE_CHUNK)]["state"] == "in use (tcache_perthread_struct)"
    assert by_addr[hex(USED1)]["user_pointer"] == hex(USED1 + 0x10)
    assert data["walk_status"] == "top" and data["arena"] == hex(ARENA)


def test_list_chunks_pages_and_limits(reg, snap):
    result = reg.dispatch("heap-lens.list_chunks", dict(snap, heap_start=hex(HEAP), main_arena=hex(ARENA),
                                                        offset=2, limit=3))
    page = ok(result)["chunks"]
    assert page["returned"] == 3 and page["total"] == 9 and page["next_offset"] == 5
    assert page["items"][0]["address"] == hex(T2) and result["meta"]["truncated"] is True
    limited = reg.dispatch("heap-lens.list_chunks", dict(snap, heap_start=hex(HEAP), max_chunks=4))
    assert ok(limited)["walk_status"] == "limit" and limited["meta"]["truncated"] is True
    assert any("max_chunks=4" in item for item in limited["warnings"])


# ---------------------------------------------------------------------------
# heap-lens.scan_arenas
# ---------------------------------------------------------------------------

def test_scan_arenas(reg, snap):
    data = ok(reg.dispatch("heap-lens.scan_arenas", dict(snap, main_arena=hex(ARENA), mp_address=hex(MP))))
    assert data["ring"] == [hex(ARENA)] and data["ring_status"] == "ok"
    arena = data["arenas"][0]
    assert arena["address"] == hex(ARENA) and arena["kind"] == "main" and arena["heap_start"] == hex(HEAP)
    assert arena["chunk_count"] == 9 and arena["free_lists"] == 3 and arena["errors"] == 0
    assert data["counts"]["arenas"] == 1 and data["target"]["glibc_version"] == "2.35"


def test_scan_arenas_broken_ring_and_issue_paging(reg, tmp_path):
    data, segments = snapshot(heap=build_heap(top_size=0xFFFFFFFFFFFFFF00), libc=build_libc(next_arena=0))
    path = write(tmp_path, "ring.core", data)
    result = reg.dispatch("heap-lens.scan_arenas", {"path": path, "segments": segments, "main_arena": hex(ARENA),
                                                    "mp_address": hex(MP), "limit": 1})
    out = ok(result)
    assert out["ring_status"] != "ok" and any("ring is not closed" in item for item in result["warnings"])
    assert out["issues"]["items"][0]["arena"] == hex(ARENA) and result["meta"]["truncated"] is True


def test_limits_mark_the_result_truncated(reg, tmp_path):
    data, segments = snapshot(libc=build_libc(next_arena=HEAP + 0x1000))
    path = write(tmp_path, "limits.core", data)
    scan = reg.dispatch("heap-lens.scan", {"path": path, "segments": segments, "heap_start": hex(HEAP),
                                           "main_arena": hex(ARENA), "max_chain": 1, "max_chunks": 4})
    assert ok(scan)["heap"]["walk_status"] == "limit" and scan["meta"]["truncated"] is True
    assert any("max_chunks=4" in item for item in scan["warnings"])
    assert any("(tcache[0]) were followed only max_chain=1" in item for item in scan["warnings"])
    ring = reg.dispatch("heap-lens.scan_arenas", {"path": path, "segments": segments, "main_arena": hex(ARENA),
                                                  "max_arenas": 1})
    assert ok(ring)["ring_status"] == "limit" and ring["meta"]["truncated"] is True
    assert any("max_arenas=1" in item for item in ring["warnings"])
    chain = reg.dispatch("heap-lens.scan_arenas", {"path": path, "segments": segments, "main_arena": hex(ARENA),
                                                   "mp_address": hex(MP), "max_chain": 1})
    assert chain["meta"]["truncated"] is True
    assert any(f"of the arena at {hex(ARENA)} (tcache[0])" in item for item in chain["warnings"])


def test_scan_arenas_unreadable_main_arena(reg, snap):
    result = reg.dispatch("heap-lens.scan_arenas", dict(snap, main_arena=hex(ARENA + LIBC_SIZE - 8)))
    assert result["error"]["code"] == "analysis_failed" and "malloc_state" in result["error"]["message"]
    outside = reg.dispatch("heap-lens.scan_arenas", dict(snap, main_arena="0x10"))
    assert outside["error"]["code"] == "invalid_input"


# ---------------------------------------------------------------------------
# heap-lens.decode_chunk
# ---------------------------------------------------------------------------

def test_decode_chunk_of_a_tcache_entry(reg, snap):
    data = ok(reg.dispatch("heap-lens.decode_chunk", dict(snap, address=hex(T1 + 0x10), user_pointer=True,
                                                          tcache_key=hex(TCACHE_KEY))))
    assert data["address"] == hex(T1) and data["requested"] == hex(T1 + 0x10) and data["as_user_pointer"] is True
    assert data["size"] == "0x20" and data["flags"] == ["PREV_INUSE"] and data["next_chunk"] == hex(T2)
    assert data["fd_revealed"] == hex(T2 + 0x10) and data["bk"] == hex(TCACHE_KEY)
    assert data["tcache_key_matches"] is True and data["free"] is False and data["mmap"] is None
    assert {item["label"] for item in data["bins"]} == {"tcache[0]", "fastbin[0]", "smallbin[2]"}
    assert data["target"]["safe_linking"] is True and data["header_problems"] == []


def test_decode_chunk_suggests_the_header_for_a_user_pointer(reg, snap):
    result = reg.dispatch("heap-lens.decode_chunk", dict(snap, address=hex(USED1 + 0x10), safe_linking="off"))
    data = ok(result)
    assert data["header_problems"] and data["suggestion"] and "looks like a user pointer" in result["warnings"][0]
    assert data["target"]["safe_linking"] is False and data["fd_revealed"] is None


def test_decode_chunk_mmapped(reg, tmp_path):
    image = Image(0x7F0000000000, 0x2000)
    image.chunk(0x7F0000000000, 0x2000, prev_inuse=False, flags=2)
    path = write(tmp_path, "mmap.bin", bytes(image.buf))
    data = ok(reg.dispatch("heap-lens.decode_chunk", {"path": path, "base": "0x7f0000000000",
                                                     "address": "0x7f0000000000", "glibc_version": "2.35"}))
    assert data["mmap"] == {"base": "0x7f0000000000", "size": "0x2000", "huge_page": False, "munmap_ok": True}
    assert data["next_chunk"] is None and data["bins"] == []


def test_decode_chunk_outside_the_snapshot(reg, snap):
    result = reg.dispatch("heap-lens.decode_chunk", dict(snap, address="0x10"))
    assert result["error"]["code"] == "invalid_input" and "truncated chunk header" in result["error"]["message"]


# ---------------------------------------------------------------------------
# heap-lens.identify_glibc
# ---------------------------------------------------------------------------

def test_identify_glibc_banner(reg, snap):
    data = ok(reg.dispatch("heap-lens.identify_glibc", {"path": snap["path"]}))
    assert data["found"] is True and data["glibc_version"] == "2.35" and data["evidence"] == "libc_banner"
    assert data["file_offset"] == HEAP_SIZE + MP + 0x100 - ARENA
    assert data["text"].startswith("GNU C Library (Ubuntu GLIBC 2.35") and data["candidates"] == 1


def test_identify_glibc_file_name_and_misses(reg, tmp_path):
    path = write(tmp_path, "maps.txt", b"GNU C Library without a version\x007f00 r-xp /lib/libc-2.31.so\n")
    data = ok(reg.dispatch("heap-lens.identify_glibc", {"path": path}))
    assert data["glibc_version"] == "2.31" and data["evidence"] == "libc_file_name" and data["candidates"] == 2


def test_identify_glibc_not_found(reg, tiny_pe):
    result = reg.dispatch("heap-lens.identify_glibc", {"path": tiny_pe})
    data = ok(result)
    assert data == {"found": False, "glibc_version": None, "evidence": None, "file_offset": None, "text": None,
                    "candidates": 0}
    assert "no glibc version string" in result["warnings"][0]


# ---------------------------------------------------------------------------
# heap-lens.decode_pointer
# ---------------------------------------------------------------------------

def test_decode_pointer(reg):
    stored = protect(T1 + 0x10, T2 + 0x10)
    exact = ok(reg.dispatch("heap-lens.decode_pointer", {"value": hex(stored), "position": hex(T1 + 0x10)}))
    assert exact["result"] == hex(T2 + 0x10) and exact["method"] == "exact" and exact["operation"] == "reveal"
    protected = ok(reg.dispatch("heap-lens.decode_pointer", {"value": hex(T2 + 0x10), "position": hex(T1 + 0x10),
                                                             "operation": "protect"}))
    assert protected["result"] == hex(stored)
    guessed = reg.dispatch("heap-lens.decode_pointer", {"value": stored})
    assert ok(guessed)["result"] == hex(T2 + 0x10) and ok(guessed)["method"] == "same_page"
    assert "same 4 KiB page" in guessed["warnings"][0] and ok(guessed)["position"] is None


def test_decode_pointer_errors(reg):
    missing = reg.dispatch("heap-lens.decode_pointer", {"value": "0x10", "operation": "protect"})
    assert missing["error"]["code"] == "invalid_input" and "needs 'position'" in missing["error"]["message"]
    wide = reg.dispatch("heap-lens.decode_pointer", {"value": "0x100000000", "position": "0x1000", "ptrsize": 4})
    assert wide["error"]["code"] == "invalid_input" and "cannot reveal" in wide["error"]["message"]
    garbage = reg.dispatch("heap-lens.decode_pointer", {"value": "zz"})
    assert garbage["error"]["code"] == "invalid_input"


# ---------------------------------------------------------------------------
# heap-lens.scan_memory (bn_analysis)
# ---------------------------------------------------------------------------

def relayed(**changes):
    heap, libc = build_heap(), build_libc()
    analysis = {
        "regions": [{"address": hex(HEAP), "data_hex": bytes(heap.buf).hex()},
                    {"address": hex(ARENA), "data_hex": bytes(libc.buf[:ARENA_SIZE]).hex()}],
        "symbols": [{"name": "main_arena", "address": hex(ARENA)}, {"name": "printf", "address": "0x1"}],
        "strings": [{"address": "0x7ffff7dd4000", "value": "unrelated"},
                    {"address": "0x7ffff7dd5000", "value": BANNER.decode().strip()}],
        "address_size": 8,
        "endianness": "little",
    }
    analysis.update(changes)
    return analysis


def test_scan_memory(reg):
    result = reg.dispatch("heap-lens.scan_memory", {"analysis": relayed(), "heap_start": hex(HEAP)})
    data = ok(result)
    assert data["target"]["glibc_source"] == "libc banner in the string at 0x7ffff7dd5000"
    assert data["arena"]["address"] == hex(ARENA) and data["arena"]["kind"] == "main"
    assert {item["label"] for item in data["free_lists"]} == {"tcache[0]", "fastbin[0]", "unsorted"}
    assert data["counts"]["errors"] == 0 and data["heap"]["chunk_count"] == 9
    assert result["meta"]["analysis_source"] == "caller_supplied" and data["mp"] is None


def test_scan_memory_without_arena_warns(reg):
    analysis = relayed(symbols=[], strings=[{"address": "0x1000", "value": "/usr/lib/libc-2.31.so"}])
    analysis["regions"] = analysis["regions"][:1]
    result = reg.dispatch("heap-lens.scan_memory", {"analysis": analysis, "heap_start": hex(HEAP)})
    data = ok(result)
    assert data["arena"] is None and data["target"]["requested_glibc_version"] == "2.31"
    assert any("no arena in the supplied data" in item for item in result["warnings"])
    analysis["strings"] = [{"address": "0x1000", "value": "no version here"}]
    result = reg.dispatch("heap-lens.scan_memory", {"analysis": analysis, "heap_start": hex(HEAP)})
    assert ok(result)["target"]["glibc_source"].startswith("default 2.35")


def test_scan_memory_input_errors(reg):
    outside = reg.dispatch("heap-lens.scan_memory", {"analysis": relayed(), "heap_start": "0x1000"})
    assert outside["error"]["code"] == "invalid_input" and "supplied memory regions" in outside["error"]["message"]
    garbage = relayed(regions=[{"address": hex(HEAP), "data_hex": "ff" * 512}], symbols=[])
    result = reg.dispatch("heap-lens.scan_memory", {"analysis": garbage, "heap_start": hex(HEAP)})
    assert result["error"]["code"] == "invalid_input" and "decodes as a glibc heap" in result["error"]["message"]
    twice = relayed(symbols=[{"name": "main_arena", "address": "0x10"}, {"name": "main_arena", "address": "0x20"}])
    result = reg.dispatch("heap-lens.scan_memory", {"analysis": twice, "heap_start": hex(HEAP)})
    assert result["error"]["code"] == "invalid_input" and "twice" in result["error"]["message"]
    clash = relayed(regions=[{"address": "0x1000", "data_hex": "00" * 16}, {"address": "0x1008", "data_hex": "01" * 16}])
    result = reg.dispatch("heap-lens.scan_memory", {"analysis": clash, "heap_start": "0x1000"})
    assert result["error"]["code"] == "invalid_input" and "inconsistent" in result["error"]["message"]
    odd = relayed(regions=[{"address": "0x1000", "data_hex": "abc"}])
    assert reg.dispatch("heap-lens.scan_memory", {"analysis": odd})["error"]["code"] == "invalid_input"
    extra = relayed(functions=[])
    assert reg.dispatch("heap-lens.scan_memory", {"analysis": extra, "heap_start": hex(HEAP)})["error"]["code"] == \
        "invalid_input"


def test_scan_memory_size_limit(reg, monkeypatch):
    monkeypatch.setattr(heap_lens, "MAX_RELAYED_BYTES", 0x1000)
    result = reg.dispatch("heap-lens.scan_memory", {"analysis": relayed(), "heap_start": hex(HEAP)})
    assert result["error"]["code"] == "limit_exceeded"


# ---------------------------------------------------------------------------
# cancellation
# ---------------------------------------------------------------------------

def test_core_cancellation_becomes_a_timeout(reg, snap, monkeypatch):
    real = plugins.import_core("heap-lens", "heap_lens")
    real_import = plugins.import_core

    def analyze_heap(*args, progress, **kwargs):
        while progress("walking"):
            time.sleep(0.01)
        raise real.AnalysisCancelled("cancelled")

    stand_in = types.SimpleNamespace(**{name: getattr(real, name) for name in dir(real) if not name.startswith("__")})
    stand_in.analyze_heap = analyze_heap
    monkeypatch.setattr(plugins, "import_core",
                        lambda plugin_id, pkg, module="": real_import(plugin_id, pkg, module) if module else stand_in)
    result = reg.dispatch("heap-lens.scan", dict(snap, heap_start=hex(HEAP)), deadline=time.monotonic() + 0.3)
    assert result["error"]["code"] == "timeout"


# ---------------------------------------------------------------------------
# real system binaries (opt-in: BN_ORCH_REAL_BINARIES=1)
# ---------------------------------------------------------------------------

SYSTEM32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")


@requires_real_binaries
@pytest.mark.real_binaries
@pytest.mark.parametrize("name", ["notepad.exe", "cmd.exe"])
def test_real_windows_binaries_are_not_heap_snapshots(plugin_registry, name):
    path = os.path.join(SYSTEM32, name)
    if not os.path.isfile(path):
        pytest.skip(f"{path} is not present")
    reg = plugin_registry("heap-lens", allowed_roots=(SYSTEM32,))
    scan = reg.dispatch("heap-lens.scan", {"path": path, "heap_start": 0})
    assert scan["error"]["code"] == "unsupported_binary" and "Windows PE image" in scan["error"]["message"]
    assert scan["meta"]["inputs"][0]["format"] == "pe"
    found = reg.dispatch("heap-lens.identify_glibc", {"path": path})
    assert found["ok"] is True and found["data"]["found"] is False and found["data"]["glibc_version"] is None
