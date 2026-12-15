"""hashforge adapter tests (need a hashforge checkout: see the plugin_registry fixture).

All inputs are synthetic and built here: raw blobs holding hash tables, a minimal PE32+ DLL with an export
directory, damaged and truncated variants.  Tests that read real system binaries are gated behind
BN_ORCH_REAL_BINARIES.
"""

from __future__ import annotations

import json
import os
import struct
import sys
import threading
import time

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import hashforge as adapter
from bn_orchestrator.adapters.base import StrictValidator
from bn_orchestrator.manifest import validate_fragment

from fixtures.builders import build_tiny_pe
from realbin import requires_real_binaries

PLUGIN = "hashforge"
MASK32 = 0xFFFFFFFF
FAST = ["ror13", "ror13_additive"]  # keeps corpus builds short; one test uses every algorithm


# ---------------------------------------------------------------------------
# independent reference implementations and builders
# ---------------------------------------------------------------------------


def ror13(name: str) -> int:
    h = 0
    for c in name.encode():
        h = (((h >> 13) | (h << 19)) & MASK32) + c & MASK32
    return h


def ror_n(name: str, n: int) -> int:
    h = 0
    for c in name.encode():
        h = (((h >> n) | (h << (32 - n))) & MASK32) + c & MASK32
    return h


KERNEL32 = ["LoadLibraryA", "GetProcAddress", "VirtualAlloc", "CreateFileW", "ExitProcess"]
SYNTH = [f"SynthFunc{index:03d}" for index in range(70)]
#: The corpus the resolving tools are given: HashForge bundles no export names since 1.0.1, so every call passes
#: the names it resolves against (here a few well-known names under two module names, as two DLLs export them).
EXPORTS = [{"module": "kernel32.dll", "names": KERNEL32}, {"module": "kernelbase.dll", "names": KERNEL32[:3]}]


def table_blob() -> bytes:
    """Padding, a 5-entry uint32 ror13 table, padding, a 3-entry uint64 table, and a cut trailing word."""
    data = bytearray(b"\x90" * 16)
    data += b"".join(struct.pack("<I", ror13(name)) for name in KERNEL32)
    data += b"\xcc" * 12
    data += b"".join(struct.pack("<Q", ror13(name)) for name in KERNEL32[:3])
    data += b"\x00" * 8 + b"\x8e\x4e"  # truncated: the file ends inside a word
    return bytes(data)


def build_export_dll(names=("Alpha", "Beta", "GetThing"), dll_name=b"synth.dll", export_rva=0x1000) -> bytes:
    """A minimal PE32+ DLL whose 0x800-byte section (RVA 0x1000, file offset 0x200) holds an export directory."""
    pe = bytearray(build_tiny_pe())
    e_lfanew = 0x40
    optional = e_lfanew + 4 + 20
    struct.pack_into("<H", pe, e_lfanew + 4 + 18, 0x2022)  # characteristics: DLL
    struct.pack_into("<II", pe, optional + 112, export_rva, 0x100)  # data directory 0: exports
    section_header = optional + 0xF0
    struct.pack_into("<I", pe, section_header + 8, 0x800)  # VirtualSize
    struct.pack_into("<I", pe, section_header + 16, 0x800)  # SizeOfRawData
    section = bytearray(0x800)
    names_rva = 0x1000 + 40
    strings = 0x1000 + 40 + 4 * len(names)
    blobs = b""
    name_rvas = []
    for name in names:
        name_rvas.append(strings + len(blobs))
        blobs += name.encode() + b"\0"
    dll_rva = strings + len(blobs)
    blobs += dll_name + b"\0"
    struct.pack_into("<IIHHIIIIIII", section, 0, 0, 0, 0, 0, dll_rva, 1, len(names), len(names), 0, names_rva, 0)
    for index, rva in enumerate(name_rvas):
        struct.pack_into("<I", section, 40 + 4 * index, rva)
    section[strings - 0x1000:strings - 0x1000 + len(blobs)] = blobs
    pe[0x200:] = section
    return bytes(pe)


def write(tmp_path, name: str, data: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


def call(plugin_registry, tool, **arguments):
    return plugin_registry(PLUGIN).dispatch(f"hashforge.{tool}", arguments)


def error_code(result):
    assert result["ok"] is False, result
    return result["error"]["code"]


# ---------------------------------------------------------------------------
# ToolSpec and manifest validity (no plugin needed)
# ---------------------------------------------------------------------------


def test_tool_specs_are_valid_and_match_the_manifest():
    names = {spec.name for spec in adapter.TOOLS}
    assert names == {"hashforge.compute_hash", "hashforge.identify", "hashforge.resolve_hashes",
                     "hashforge.find_tables", "hashforge.list_exports", "hashforge.resolve_constants"}
    for spec in adapter.TOOLS:
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert spec.input_schema["additionalProperties"] is False
        assert len(spec.name) <= 40
    requirements = {spec.name: spec.requirement for spec in adapter.TOOLS}
    assert requirements["hashforge.find_tables"] == requirements["hashforge.list_exports"] == "raw_bytes"
    assert requirements["hashforge.resolve_constants"] == "bn_analysis"
    path = os.path.join(os.path.dirname(adapter.__file__), "..", "manifest", "hashforge.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    fragment = validate_fragment(json.loads(raw.decode("utf-8")), "hashforge.json")
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in adapter.TOOLS}


def test_missing_plugin_still_lists_the_tools(registry, tiny_pe):
    arguments = {
        "hashforge.compute_hash": {"name": "LoadLibraryA"},
        "hashforge.identify": {"samples": [{"name": "A", "hash": 1}]},
        "hashforge.resolve_hashes": {"values": [1], "exports": EXPORTS},
        "hashforge.find_tables": {"path": tiny_pe, "exports": EXPORTS},
        "hashforge.list_exports": {"path": tiny_pe},
        "hashforge.resolve_constants": {"analysis": {"constants": [{"address": 1, "value": 1}]}, "exports": EXPORTS},
    }
    for name, args in arguments.items():
        assert registry.get(name) is not None
        assert error_code(registry.dispatch(name, args)) == "plugin_unavailable", name


# ---------------------------------------------------------------------------
# hashforge.compute_hash
# ---------------------------------------------------------------------------


def test_compute_hash_known_vectors(plugin_registry):
    result = call(plugin_registry, "compute_hash", name="LoadLibraryA", module="KERNEL32.DLL")
    assert result["ok"] is True, result["error"]
    data = result["data"]
    values = {item["algorithm"]: item["value"] for item in data["hashes"]}
    assert len(values) == 22 and data["module"] == "kernel32.dll"
    assert values["ror13"] == f"0x{ror13('LoadLibraryA'):08x}" == "0xec0e4e8e"
    assert values["ror13_additive"] == "0x0726774c"  # the Metasploit block_api constant
    assert values["crc32"] == "0x3fc1bd8d"
    assert result["warnings"] == []


def test_compute_hash_custom_and_missing_module(plugin_registry):
    result = call(plugin_registry, "compute_hash", name="LoadLibraryA", algorithms=["djb2", "ror13_additive"],
                  custom_algorithms=["mydjb2: init 5381; h = h * 33 + c;"])
    hashes = {item["algorithm"]: item for item in result["data"]["hashes"]}
    assert hashes["mydjb2"]["value"] == hashes["djb2"]["value"] and hashes["mydjb2"]["builtin"] is False
    assert hashes["ror13_additive"]["value"] is None
    assert any("pass module" in warning for warning in result["warnings"])


def test_compute_hash_step_limit_is_a_warning(plugin_registry):
    program = "slow: h = ((h * 33 + c) ^ (h + c)) * (h + c) + c;"
    result = call(plugin_registry, "compute_hash", name="A" * 1000, algorithms=["ror13"], custom_algorithms=[program])
    hashes = {item["algorithm"]: item["value"] for item in result["data"]["hashes"]}
    assert hashes["slow"] is None and hashes["ror13"] is not None
    assert any("slow cannot hash this name" in warning for warning in result["warnings"])


@pytest.mark.parametrize(
    "arguments, fragment",
    [
        ({"name": "Load\x01Library"}, "printable"),
        ({"name": "x", "module": "a!b"}, "module"),
        ({"name": "x", "algorithms": ["md5"]}, "unknown built-in algorithm"),
        ({"name": "x", "custom_algorithms": ["bad: h = ;"]}, "custom algorithm rejected"),
        ({"name": ""}, "invalid arguments"),
    ],
)
def test_compute_hash_rejects_bad_input(plugin_registry, arguments, fragment):
    result = call(plugin_registry, "compute_hash", **arguments)
    assert error_code(result) == "invalid_input" and fragment in result["error"]["message"]


# ---------------------------------------------------------------------------
# hashforge.identify
# ---------------------------------------------------------------------------


def test_identify_plain_xor_and_rotation(plugin_registry):
    plain = call(plugin_registry, "identify", algorithms=["ror13", "djb2", "ror13_additive"],
                 samples=[{"name": name, "hash": ror13(name)} for name in KERNEL32[:3]])
    assert plain["ok"] is True, plain["error"]
    assert plain["data"]["explanations"][0] == {"algorithm": "ror13", "method": "plain", "key": None,
                                                "rotation": None, "description": "ror13"}
    assert plain["data"]["skipped_algorithms"] == ["ror13_additive"]
    keyed = call(plugin_registry, "identify", algorithms=["ror13"],
                 samples=[{"name": name, "hash": f"0x{ror13(name) ^ 0x1234abcd:x}"} for name in KERNEL32[:2]])
    assert {"algorithm": "ror13", "method": "xor", "key": "0x1234abcd", "rotation": None,
            "description": "ror13 ^ 0x1234abcd"} in keyed["data"]["explanations"]
    rotated = call(plugin_registry, "identify", algorithms=["crc32"],
                   samples=[{"name": name, "hash": ror_n(name, 7)} for name in KERNEL32[:2]])
    assert [(item["method"], item["rotation"]) for item in rotated["data"]["explanations"]] == [("ror", 7)]


def test_identify_honest_warnings(plugin_registry):
    single = call(plugin_registry, "identify", algorithms=["ror13"], samples=[{"name": "LoadLibraryA", "hash": 7}])
    assert single["ok"] is True and single["data"]["explanations"] == []
    assert any("single sample" in warning for warning in single["warnings"])
    assert any("no tested algorithm explains" in warning for warning in single["warnings"])


def test_identify_does_not_claim_to_test_an_unhashable_custom_program(plugin_registry):
    samples = [{"name": "A" * 1000, "hash": ror13("A" * 1000)}, {"name": "LoadLibraryA", "hash": ror13("LoadLibraryA")}]
    result = call(plugin_registry, "identify", samples=samples, algorithms=["ror13"],
                  custom_algorithms=["slow: h = ((h * 33 + c) ^ (h + c)) * (h + c) + c;"])
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["tested_algorithms"] == ["ror13"] and data["skipped_algorithms"] == ["slow"]
    assert [item["algorithm"] for item in data["explanations"]] == ["ror13"]
    assert any("slow cannot hash every sample name" in warning for warning in result["warnings"])


@pytest.mark.parametrize(
    "sample, fragment",
    [({"name": "A", "hash": "4294967296"}, "does not fit in 32 bits"),
     ({"name": "A\n", "hash": 1}, "printable"),
     ({"name": "A", "hash": "0x1ffffffff"}, "invalid arguments")],
)
def test_identify_rejects_bad_samples(plugin_registry, sample, fragment):
    result = call(plugin_registry, "identify", samples=[sample])
    assert error_code(result) == "invalid_input" and fragment in result["error"]["message"]


# ---------------------------------------------------------------------------
# hashforge.resolve_hashes
# ---------------------------------------------------------------------------


def test_resolve_hashes_statuses(plugin_registry):
    values = ["0x0726774c", ror13("VirtualAlloc"), 5, -1, "0x12345678", "0x100000000", "0xFFFFFFFF8726774c"]
    result = call(plugin_registry, "resolve_hashes", values=values, algorithms=FAST, exports=EXPORTS)
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["corpus"]["algorithms"] == FAST and "bundled" not in data["corpus"]
    assert data["corpus"]["modules"] == 2 and data["corpus"]["names"] == 8
    assert data["corpus"]["min_value"] == "0x00010000"
    items = data["results"]["items"]
    assert [item["status"] for item in items] == ["resolved", "resolved", "below_min_value", "ignored_value",
                                                  "unknown", "not_32bit", "unknown"]
    first = items[0]
    assert first["matches"][0] == {"algorithm": "ror13_additive", "label": "kernel32.dll!LoadLibraryA",
                                   "module": "kernel32.dll", "export": "LoadLibraryA"}
    assert first["inline_label"] == "kernel32!LoadLibraryA"
    assert first["comment"] == "[HashForge] 0x0726774c = kernel32.dll!LoadLibraryA (ror13_additive)"
    assert items[5]["value"] is None and items[6]["value"] == "0x8726774c"
    assert data["summary"] == {"values": 7, "resolved": 2, "unknown": 2, "below_min_value": 1, "ignored_value": 1,
                               "not_32bit": 1}
    assert any("unknown" in warning for warning in result["warnings"])


def test_resolve_hashes_with_every_algorithm_and_xor_key(plugin_registry):
    key = 0x5A5A5A5A
    result = call(plugin_registry, "resolve_hashes", values=[ror13("GetProcAddress") ^ key], xor_key=f"0x{key:x}",
                  limit=1, exports=EXPORTS)
    data = result["data"]
    assert len(data["corpus"]["algorithms"]) == 22 and data["corpus"]["xor_key"] == "0x5a5a5a5a"
    item = data["results"]["items"][0]
    assert item["status"] == "resolved" and item["comment"].endswith("[xor 0x5a5a5a5a]")
    assert {match["export"] for match in item["matches"]} == {"GetProcAddress"}


def test_resolve_hashes_with_supplied_exports_and_paging(plugin_registry):
    result = call(plugin_registry, "resolve_hashes", values=[ror13(name) for name in SYNTH[:5]],
                  algorithms=["ror13"], exports=[{"module": "Synth.DLL", "names": SYNTH}], min_value=0, limit=2,
                  offset=1)
    data = result["data"]
    assert data["corpus"] == {"modules": 1, "names": 70, "algorithms": ["ror13"], "entries": 70,
                              "xor_key": "0x00000000", "min_value": "0x00000000"}
    page = data["results"]
    assert page["total"] == 5 and page["returned"] == 2 and page["next_offset"] == 3
    assert page["items"][0]["matches"][0]["label"] == "synth.dll!SynthFunc001"
    assert result["meta"]["truncated"] is True


def test_resolve_hashes_custom_program_corpus_and_hash_errors(plugin_registry):
    long_name = "L" * 1000
    program = "slow: h = ((h * 33 + c) ^ (h + c)) * (h + c) + c;"
    result = call(plugin_registry, "resolve_hashes", values=[ror13("Short")], algorithms=["ror13"],
                  custom_algorithms=[program], exports=[{"module": "m.dll", "names": ["Short", long_name]}])
    assert result["data"]["corpus"]["algorithms"] == ["ror13", "slow"]
    assert any("slow: 1 export name(s) could not be hashed" in warning for warning in result["warnings"])


@pytest.mark.parametrize(
    "arguments, code, fragment",
    [
        ({"exports": [{"module": "a.dll", "names": []}]}, "invalid_input", "corpus is empty"),
        ({"exports": None}, "invalid_input", "invalid arguments"),  # exports are required: no corpus is bundled
        ({"use_bundled": True}, "invalid_input", "invalid arguments"),  # the option went with the bundled corpus
        ({"exports": [{"module": "a/b.dll", "names": ["X"]}]}, "invalid_input", "$.exports[0].module"),
        ({"exports": [{"module": "a.dll", "names": ["ok", "bad\x00"]}]}, "invalid_input", "$.exports[0].names[1]"),
        ({"values": ["-0x80000001"]}, "invalid_input", "$.values[0]"),
        ({"xor_key": "99999999999"}, "invalid_input", "invalid arguments"),
        ({"xor_key": "4294967296"}, "invalid_input", "does not fit in 32 bits"),
    ],
)
def test_resolve_hashes_rejects_bad_input(plugin_registry, arguments, code, fragment):
    arguments.setdefault("values", [1])
    arguments.setdefault("exports", EXPORTS)
    if arguments["exports"] is None:
        del arguments["exports"]
    result = call(plugin_registry, "resolve_hashes", algorithms=["ror13"], **arguments)
    assert error_code(result) == code and fragment in result["error"]["message"]


def test_resolve_hashes_caps_supplied_names(plugin_registry):
    exports = [{"module": f"m{index}.dll", "names": [f"N{index}_{n}" for n in range(20000)]} for index in range(6)]
    result = call(plugin_registry, "resolve_hashes", values=[1], algorithms=["ror13"], exports=exports)
    assert error_code(result) == "limit_exceeded"


# ---------------------------------------------------------------------------
# stand-in cores for defensive branches
# ---------------------------------------------------------------------------


class _Patched:
    def __init__(self, real, **attributes):
        self._real = real
        self.__dict__.update(attributes)

    def __getattr__(self, name):
        return getattr(self._real, name)


def patch_module(monkeypatch, module_name, **attributes):
    real_import = plugins.import_core

    def import_core(plugin_id, pkg, module=""):
        loaded = real_import(plugin_id, pkg, module)
        return _Patched(loaded, **attributes) if module == module_name else loaded

    monkeypatch.setattr(plugins, "import_core", import_core)


def test_the_corpus_is_only_what_the_caller_supplies(plugin_registry, monkeypatch):
    """HashForge 1.0.1 bundles no export names: the adapter never looks for them, and says so when none are given."""
    registry = plugin_registry(PLUGIN)
    imported = []
    real_import = plugins.import_core

    def recording(plugin_id, pkg, module=""):
        imported.append(module)
        return real_import(plugin_id, pkg, module)

    monkeypatch.setattr(plugins, "import_core", recording)
    result = registry.dispatch("hashforge.resolve_hashes", {"values": [ror13("VirtualAlloc")], "algorithms": ["ror13"],
                                                            "exports": EXPORTS})
    assert result["ok"] is True and "bundled" not in imported
    assert {match["label"] for match in result["data"]["results"]["items"][0]["matches"]} == {
        "kernel32.dll!VirtualAlloc", "kernelbase.dll!VirtualAlloc"}
    for tool in ("resolve_hashes", "find_tables", "resolve_constants"):
        spec = registry.get(f"hashforge.{tool}")
        assert "exports" in spec.input_schema["required"], tool
        assert "bundles none" in spec.description, tool
    missing = registry.dispatch("hashforge.resolve_hashes", {"values": [1], "algorithms": ["ror13"]})
    assert error_code(missing) == "invalid_input"


def test_corpus_cap_in_the_core_is_analysis_failed(plugin_registry, monkeypatch):
    registry = plugin_registry(PLUGIN)
    errors = plugins.import_core(PLUGIN, "hashforge", "errors")

    def capped(*args, **kwargs):
        raise errors.CorpusError("more than 4000000 labels")

    patch_module(monkeypatch, "corpus", CorpusBuilder=capped)
    result = registry.dispatch("hashforge.resolve_hashes", {"values": [1], "algorithms": ["ror13"],
                                                            "exports": EXPORTS})
    assert error_code(result) == "analysis_failed" and "cannot be built" in result["error"]["message"]


def largest_exports():
    """The most names one call accepts (adapter.MAX_EXTRA_NAMES), in modules of the most names each."""
    per_module = adapter.MAX_EXTRA_NAMES_PER_MODULE
    return [{"module": f"m{index}.dll", "names": [f"Name{index}_{n}" for n in range(per_module)]}
            for index in range(adapter.MAX_EXTRA_NAMES // per_module)]


def test_corpus_build_honours_the_deadline(plugin_registry):
    registry = plugin_registry(PLUGIN)
    # 100 000 names under all 22 built-in algorithms: seconds of hashing, far past a 0.3 s budget
    result = registry.dispatch("hashforge.resolve_hashes", {"values": [1], "exports": largest_exports()},
                               deadline=time.monotonic() + 0.3)
    assert error_code(result) == "timeout"


def counted_builds(monkeypatch, delay=0.0):
    """Count (and optionally slow down) the corpus builds of the adapter; returns the counters."""
    real_build = adapter._build
    counters = {"builds": 0, "running": 0, "most_at_once": 0}
    guard = threading.Lock()

    def build(*args, **kwargs):
        with guard:
            counters["builds"] += 1
            counters["running"] += 1
            counters["most_at_once"] = max(counters["most_at_once"], counters["running"])
        try:
            time.sleep(delay)
            return real_build(*args, **kwargs)
        finally:
            with guard:
                counters["running"] -= 1

    monkeypatch.setattr(adapter, "_build", build)
    return counters


def test_every_call_builds_the_corpus_of_its_own_exports(plugin_registry, monkeypatch):
    registry = plugin_registry(PLUGIN)
    counters = counted_builds(monkeypatch)
    value = ror13("VirtualAlloc")
    first = registry.dispatch("hashforge.resolve_hashes", {"values": [value], "algorithms": FAST, "exports": EXPORTS})
    second = registry.dispatch("hashforge.resolve_hashes", {"values": [value], "algorithms": FAST, "xor_key": 0,
                                                            "exports": EXPORTS})
    assert first["ok"] and second["ok"] and counters["builds"] == 2  # nothing is kept between calls
    assert first["data"]["corpus"] == second["data"]["corpus"]
    assert first["data"]["results"] == second["data"]["results"]
    path = write(adapter_tmp(registry), "blob.bin", table_blob())
    tables = registry.dispatch("hashforge.find_tables", {"path": path, "algorithms": FAST, "exports": EXPORTS})
    assert tables["ok"] and tables["data"]["scan"]["entries"] == 8 and counters["builds"] == 3
    other = registry.dispatch("hashforge.resolve_hashes", {"values": [value], "algorithms": FAST,
                                                           "exports": [{"module": "m.dll", "names": ["X"]}]})
    assert other["ok"] and other["data"]["results"]["items"][0]["status"] == "unknown" and counters["builds"] == 4


def adapter_tmp(registry):
    """The temporary directory the registry may read (the second allowed root of the plugin_registry fixture)."""
    import pathlib

    return pathlib.Path(registry.config.allowed_roots[1])


def test_concurrent_calls_build_one_corpus_at_a_time(plugin_registry, monkeypatch):
    registry = plugin_registry(PLUGIN)
    counters = counted_builds(monkeypatch, delay=0.3)
    results = []

    def run():
        results.append(registry.dispatch("hashforge.resolve_hashes", {"values": [1], "algorithms": FAST,
                                                                      "exports": EXPORTS}))

    workers = [threading.Thread(target=run) for _ in range(4)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(60)
    assert len(results) == 4 and all(result["ok"] for result in results)
    assert counters["builds"] == 4 and counters["most_at_once"] == 1


def test_builds_of_different_corpora_never_overlap(plugin_registry, monkeypatch):
    registry = plugin_registry(PLUGIN)
    counters = counted_builds(monkeypatch, delay=0.2)
    results = []

    def run(index):
        exports = [{"module": "m.dll", "names": [f"Name{index}"]}]
        results.append(registry.dispatch("hashforge.resolve_hashes", {"values": [1], "algorithms": ["ror13"],
                                                                      "exports": exports}))

    workers = [threading.Thread(target=run, args=(index,)) for index in range(3)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(60)
    assert len(results) == 3 and all(result["ok"] for result in results)
    assert counters["builds"] == 3 and counters["most_at_once"] == 1  # one at a time: one build's memory at once


def test_waiting_for_another_build_honours_the_deadline(plugin_registry):
    registry = plugin_registry(PLUGIN)
    with adapter._BUILD_LOCK:  # another call is building a corpus
        result = registry.dispatch("hashforge.resolve_hashes", {"values": [1], "algorithms": ["ror13"],
                                                                "exports": EXPORTS},
                                   deadline=time.monotonic() + 0.3)
    assert error_code(result) == "timeout"  # instead of waiting past the deadline


def test_corpus_hashing_checks_the_deadline_between_names(plugin_registry):
    """The core reports progress only per algorithm; the adapter's wrapper also stops inside one algorithm."""
    from bn_orchestrator.adapters.base import CallContext
    from bn_orchestrator.errors import DeadlineExceededError

    plugin_registry(PLUGIN)
    algorithms = plugins.import_core(PLUGIN, "hashforge", "algorithms")
    config = plugins.import_core(PLUGIN, "hashforge", "config")
    custom, problems = config.parse_custom_algorithms(["mine: h = h * 31 + c;"], reserved=set())
    assert not problems
    for original in (custom[0], algorithms.BUILTIN_ALGORITHMS["ror13_additive"]):
        ctx = CallContext("hashforge.resolve_hashes", "none", deadline=time.monotonic() + 3600)
        wrapped = adapter._deadline_checked(ctx, algorithms, original)
        assert (wrapped.name, wrapped.builtin, wrapped.uses_module) == (original.name, original.builtin,
                                                                        original.uses_module)
        assert wrapped.hash("LoadLibraryA", "kernel32.dll") == original.hash("LoadLibraryA", "kernel32.dll")
        ctx.deadline = time.monotonic() - 1
        with pytest.raises(DeadlineExceededError):
            for _ in range(adapter.HASH_CHECK_EVERY):
                wrapped.hash("LoadLibraryA", "kernel32.dll")


def test_table_scan_honours_the_deadline(plugin_registry, monkeypatch, tmp_path):
    registry = plugin_registry(PLUGIN)

    def endless(data, word_size, resolve, **kwargs):
        while True:
            resolve(0x12345678)

    patch_module(monkeypatch, "scanner", scan_tables_with=endless)
    path = write(tmp_path, "blob.bin", table_blob())
    result = registry.dispatch("hashforge.find_tables", {"path": path, "algorithms": ["ror13"], "exports": EXPORTS},
                               deadline=time.monotonic() + 2)
    assert error_code(result) == "timeout"


def test_uint64_scan_without_resolvable_words_is_cancellable(plugin_registry, monkeypatch, tmp_path):
    """Words above 32 bits never reach the resolve callback, so only the core's should_stop can stop the scan."""
    registry = plugin_registry(PLUGIN)
    real_scanner = plugins.import_core(PLUGIN, "hashforge", "scanner")
    event = threading.Event()
    seen = []

    def cancelled_while_scanning(data, word_size, resolve, **kwargs):
        seen.append(sorted(kwargs))
        event.set()  # the client cancels once the scan has started
        return real_scanner.scan_tables_with(data, word_size, resolve, **kwargs)

    patch_module(monkeypatch, "scanner", scan_tables_with=cancelled_while_scanning)
    # every uint64 word is 0xffffffffffffffff: more than one poll interval of words, none of them resolved
    path = write(tmp_path, "ff.bin", b"\xff" * (real_scanner.POLL_WORDS * 8 * 2))
    result = registry.dispatch("hashforge.find_tables", {"path": path, "algorithms": ["ror13"], "exports": EXPORTS,
                                                         "word_sizes": [8], "unaligned": True}, cancel_event=event)
    assert error_code(result) == "cancelled"  # not a partial scan reported as complete
    assert seen and "should_stop" in seen[0]


def test_list_exports_hashing_is_cancellable(plugin_registry, monkeypatch, tmp_path):
    registry = plugin_registry(PLUGIN)
    real_exports = plugins.import_core(PLUGIN, "hashforge", "pe_exports")
    event = threading.Event()
    seen = []

    def cancelled_after_parsing(data, **kwargs):
        seen.append(sorted(kwargs))
        parsed = real_exports.parse_pe_exports(data, **kwargs)
        event.set()  # the client cancels while the page is hashed
        return parsed

    patch_module(monkeypatch, "pe_exports", parse_pe_exports=cancelled_after_parsing)
    path = write(tmp_path, "synth.dll", build_export_dll())
    result = registry.dispatch("hashforge.list_exports", {"path": path, "algorithms": ["ror13"]}, cancel_event=event)
    assert error_code(result) == "cancelled"
    assert seen == [["check"]]  # the parse itself polls the call's check too


# ---------------------------------------------------------------------------
# hashforge.find_tables
# ---------------------------------------------------------------------------


def test_find_tables_in_a_raw_blob(plugin_registry, tmp_path):
    path = write(tmp_path, "shellcode.bin", table_blob())
    result = call(plugin_registry, "find_tables", path=path, algorithms=FAST, exports=EXPORTS)
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["file"] == {"name": "shellcode.bin", "size": len(table_blob()), "format": "raw"}
    tables = data["tables"]["items"]
    assert [(t["file_offset"], t["count"], t["word_size"]) for t in tables] == [(16, 5, 4), (48, 3, 8)]
    first = tables[0]
    assert first["end_offset"] == 36 and first["algorithms"] == ["ror13"] and first["entries_truncated"] is False
    assert first["entries"][0] == {"file_offset": 16, "value": "0xec0e4e8e", "algorithm": "ror13",
                                   "label": "kernel32.dll!LoadLibraryA", "module": "kernel32.dll",
                                   "export": "LoadLibraryA"}
    assert [entry["export"] for entry in first["entries"]] == KERNEL32
    assert data["scan"]["entries"] == 8 and result["meta"]["truncated"] is False


def test_find_tables_big_endian_unaligned_and_caps(plugin_registry, tmp_path):
    blob = b"\x01" * 3 + b"".join(struct.pack(">I", ror13(name)) for name in SYNTH) + b"\x02" * 5
    path = write(tmp_path, "be.bin", blob)
    common = dict(algorithms=["ror13"], exports=[{"module": "synth.dll", "names": SYNTH}])
    aligned = call(plugin_registry, "find_tables", path=path, big_endian=True, **common)
    assert aligned["data"]["tables"]["total"] == 0
    assert any("no table" in warning for warning in aligned["warnings"])
    found = call(plugin_registry, "find_tables", path=path, big_endian=True, unaligned=True, word_sizes=[4], **common)
    table = found["data"]["tables"]["items"][0]
    assert table["file_offset"] == 3 and table["count"] == 70 and table["entries_truncated"] is True
    assert len(table["entries"]) == 64 and found["meta"]["truncated"] is True
    assert entries_warning(found)
    capped = call(plugin_registry, "find_tables", path=write(tmp_path, "two.bin", table_blob()), max_tables=1,
                  algorithms=["ror13"], exports=EXPORTS)
    assert capped["data"]["tables"]["total"] == 1 and capped["meta"]["truncated"] is True
    assert any("max_tables=1" in warning for warning in capped["warnings"])


def test_find_tables_exactly_max_tables_is_complete(plugin_registry, tmp_path):
    path = write(tmp_path, "two.bin", table_blob())  # one uint32 and one uint64 table
    exact = call(plugin_registry, "find_tables", path=path, max_tables=2, algorithms=["ror13"], exports=EXPORTS)
    assert exact["data"]["tables"]["total"] == 2 and exact["meta"]["truncated"] is False
    assert not any("max_tables" in warning for warning in exact["warnings"])
    only4 = call(plugin_registry, "find_tables", path=path, max_tables=1, word_sizes=[4], algorithms=["ror13"],
                 exports=EXPORTS)
    assert only4["data"]["tables"]["total"] == 1 and only4["meta"]["truncated"] is False


def test_pages_are_shortened_to_the_response_limit(plugin_registry, tmp_path):
    registry = plugin_registry(PLUGIN, max_response_bytes=64 * 1024)
    # 30 tables of 64 synthetic entries each: about 10 KiB per table, far above a 64 KiB response at limit=50.
    blob = b"".join(b"".join(struct.pack("<I", ror13(name)) for name in SYNTH[:64]) + bytes(4) for _ in range(30))
    path = write(tmp_path, "many.bin", blob)
    common = {"algorithms": ["ror13"], "exports": [{"module": "synth.dll", "names": SYNTH}], "word_sizes": [4]}
    first = registry.dispatch("hashforge.find_tables", dict(common, path=path))
    assert first["ok"] is True, first["error"]
    page = first["data"]["tables"]
    assert page["total"] == 30 and 1 <= page["returned"] < 30 and page["next_offset"] == page["returned"]
    assert page["limit"] == 50 and first["meta"]["truncated"] is True
    assert any("shortened" in warning and f"offset={page['returned']}" in warning for warning in first["warnings"])
    rest = registry.dispatch("hashforge.find_tables", dict(common, path=path, offset=page["next_offset"]))
    assert rest["ok"] is True and rest["data"]["tables"]["items"][0]["file_offset"] == page["returned"] * 65 * 4
    long_names = [f"{index:03d}" + "L" * 1000 for index in range(40)]
    resolved = registry.dispatch("hashforge.resolve_hashes", {
        "values": [ror13(name) for name in long_names], "algorithms": ["ror13"],
        "exports": [{"module": "long.dll", "names": long_names}]})
    assert resolved["ok"] is True, resolved["error"]
    results = resolved["data"]["results"]
    assert 1 <= results["returned"] < 40 and results["next_offset"] == results["returned"]


def entries_warning(result):
    return any("list only their first 64 entries" in warning for warning in result["warnings"])


def test_find_tables_garbage_truncated_and_empty(plugin_registry, tmp_path):
    garbage = write(tmp_path, "garbage.bin", bytes(range(256)) * 8)
    result = call(plugin_registry, "find_tables", path=garbage, algorithms=["ror13"], exports=EXPORTS)
    assert result["ok"] is True and result["data"]["tables"]["total"] == 0
    cut = write(tmp_path, "cut.bin", table_blob()[:16 + 4 * 4 + 2])  # the table loses its last entry halfway
    result = call(plugin_registry, "find_tables", path=cut, algorithms=["ror13"], exports=EXPORTS)
    assert [t["count"] for t in result["data"]["tables"]["items"]] == [4]
    empty = write(tmp_path, "empty.bin", b"")
    assert error_code(call(plugin_registry, "find_tables", path=empty, exports=EXPORTS)) == "unsupported_binary"
    missing = str(tmp_path / "nope.bin")
    assert error_code(call(plugin_registry, "find_tables", path=missing, exports=EXPORTS)) == "file_not_found"


def test_find_tables_reports_the_plugins_entry_cap(plugin_registry, monkeypatch, tmp_path):
    """The core stops a scan after DEFAULT_MAX_ENTRIES table entries; the result says it may be incomplete."""
    registry = plugin_registry(PLUGIN)
    path = write(tmp_path, "two.bin", table_blob())
    full = registry.dispatch("hashforge.find_tables", {"path": path, "algorithms": ["ror13"], "exports": EXPORTS})
    assert full["ok"] is True and full["meta"]["truncated"] is False
    assert not any("table entries" in warning for warning in full["warnings"])
    patch_module(monkeypatch, "scanner", DEFAULT_MAX_ENTRIES=4)
    capped = registry.dispatch("hashforge.find_tables", {"path": path, "algorithms": ["ror13"], "word_sizes": [4],
                                                         "exports": EXPORTS})
    assert capped["ok"] is True and capped["data"]["scan"]["entries"] == 4
    assert capped["meta"]["truncated"] is True
    assert any("stopped after 4 table entries" in warning for warning in capped["warnings"])


# ---------------------------------------------------------------------------
# hashforge.list_exports
# ---------------------------------------------------------------------------


def test_list_exports_of_a_synthetic_dll(plugin_registry, tmp_path):
    path = write(tmp_path, "synth.dll", build_export_dll())
    result = call(plugin_registry, "list_exports", path=path, algorithms=["ror13", "ror13_additive"], limit=2)
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["dll_name"] == "synth.dll" and data["module"] == "synth.dll"
    assert data["machine"] == "0x8664" and data["pe32_plus"] is True
    assert data["export_count"] == 3 and data["skipped"] == 0
    items = data["exports"]["items"]
    assert [item["name"] for item in items] == ["Alpha", "Beta"]
    assert items[0]["hashes"]["ror13"] == f"0x{ror13('Alpha'):08x}"
    assert data["exports"]["next_offset"] == 2 and result["meta"]["truncated"] is True


def test_list_exports_without_hashes_and_custom_only(plugin_registry, tmp_path):
    path = write(tmp_path, "synth.dll", build_export_dll(names=("Alpha", "Bad\x01Name", "C" * 1000)))
    plain = call(plugin_registry, "list_exports", path=path)
    assert plain["data"]["algorithms"] == [] and plain["data"]["exports"]["items"][0]["hashes"] is None
    assert plain["data"]["skipped"] == 1 and any("skipped" in warning for warning in plain["warnings"])
    custom = call(plugin_registry, "list_exports", path=path,
                  custom_algorithms=["slow: h = ((h * 33 + c) ^ (h + c)) * (h + c) + c;"])
    assert custom["data"]["algorithms"] == ["slow"]
    hashes = [item["hashes"]["slow"] for item in custom["data"]["exports"]["items"]]
    assert hashes[0] is not None and hashes[1] is None
    assert any("slow could not hash 1 name(s)" in warning for warning in custom["warnings"])


def test_list_exports_of_an_image_without_exports(plugin_registry, tiny_pe):
    result = call(plugin_registry, "list_exports", path=tiny_pe)
    assert result["ok"] is True and result["data"]["export_count"] == 0 and result["data"]["dll_name"] is None
    assert result["data"]["module"] == "tiny_pe.bin"
    assert any("exports no names" in warning for warning in result["warnings"])


def test_list_exports_damaged_truncated_and_wrong_format(plugin_registry, tmp_path):
    damaged = write(tmp_path, "damaged.dll", build_export_dll(export_rva=0x9000))
    result = call(plugin_registry, "list_exports", path=damaged)
    assert error_code(result) == "analysis_failed" and "export directory cannot be read" in result["error"]["message"]
    truncated = write(tmp_path, "cut.dll", build_export_dll()[:0x80])
    assert error_code(call(plugin_registry, "list_exports", path=truncated)) == "analysis_failed"
    for name, content in (("x.elf", b"\x7fELF" + bytes(60)), ("dos.exe", b"MZ" + bytes(62)),
                          ("garbage.bin", bytes(range(256)) * 2), ("empty.bin", b"")):
        assert error_code(call(plugin_registry, "list_exports", path=write(tmp_path, name, content))) == \
            "unsupported_binary", name


# ---------------------------------------------------------------------------
# hashforge.resolve_constants
# ---------------------------------------------------------------------------

ANALYSIS = {
    "lines": [
        {"address": "0x401000", "text": "push    0x726774c", "function": "0x401000"},
        {"address": "0x401005", "text": "mov     ecx, 0xec0e4e8e  ; data_4010a0", "function": "0x401000"},
        {"address": "0x40100a", "text": "call    0x140001000"},
        {"address": "0x40100f", "text": "eax = sub_401200(-0x13f1b172) + 0x10"},
        {"address": "0x401014", "text": "mov rax, -0xffffffffff"},
    ],
    "constants": [
        {"address": 4198400, "value": "0x0726774c", "function": 4198400, "operand": 0},
        {"address": "0x401020", "value": ror13("VirtualAlloc"), "source": "mlil"},
    ],
    "functions": [{"address": "0x401000", "name": "start"}],
}


def test_resolve_constants(plugin_registry):
    result = call(plugin_registry, "resolve_constants", analysis=ANALYSIS, algorithms=FAST, exports=EXPORTS)
    assert result["ok"] is True, result["error"]
    data = result["data"]
    items = data["resolved"]["items"]
    assert [(item["address"], item["value"], item["source"]) for item in items] == [
        ("0x401000", "0x0726774c", "disassembly"),
        ("0x401020", f"0x{ror13('VirtualAlloc'):08x}", "mlil"),
        ("0x401005", "0xec0e4e8e", "text"),
        ("0x40100f", "0xec0e4e8e", "text"),
    ]
    assert items[0]["function"] == {"address": "0x401000", "name": "start"} and items[0]["operand"] == 0
    assert items[1]["function"] is None
    assert items[0]["comment"] == "[HashForge] 0x0726774c = kernel32.dll!LoadLibraryA (ror13_additive)"
    assert items[2]["inline_label"] == "kernel32!LoadLibraryA (+1)"
    assert data["summary"] == {"constants": 8, "skipped_not_32bit": 2, "distinct_refs": 5, "resolved_refs": 4,
                               "resolved_values": 3, "functions": 1}
    assert result["meta"]["analysis_source"] == "caller_supplied"


def test_resolve_constants_nothing_found_and_paging(plugin_registry):
    analysis = {"constants": [{"address": 1, "value": "0x12345678"}]}
    result = call(plugin_registry, "resolve_constants", analysis=analysis, algorithms=["ror13"], exports=EXPORTS)
    assert result["ok"] is True and result["data"]["resolved"]["total"] == 0
    assert any("not seen" in warning for warning in result["warnings"])
    paged = call(plugin_registry, "resolve_constants", analysis=ANALYSIS, algorithms=FAST, limit=1, exports=EXPORTS)
    assert paged["data"]["resolved"]["next_offset"] == 1 and paged["meta"]["truncated"] is True


@pytest.mark.parametrize(
    "analysis, code, fragment",
    [
        ({}, "invalid_input", "no constants and no lines"),
        ({"constants": [], "lines": []}, "invalid_input", "no constants and no lines"),
        ({"constants": [{"address": 1}]}, "invalid_input", "$.analysis.constants[0]"),
        ({"constants": [{"address": 1, "value": 1}], "il": []}, "invalid_input", "invalid arguments"),
        ({"lines": [{"address": 1, "text": "0x1 " * 1024}] * 100}, "limit_exceeded", "split the call"),
    ],
)
def test_resolve_constants_rejects_bad_analysis(plugin_registry, analysis, code, fragment):
    result = call(plugin_registry, "resolve_constants", analysis=analysis, algorithms=["ror13"], exports=EXPORTS)
    assert error_code(result) == code and fragment in result["error"]["message"]


# ---------------------------------------------------------------------------
# real system binaries (opt-in: BN_ORCH_REAL_BINARIES=1)
# ---------------------------------------------------------------------------

SYSTEM32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")


@requires_real_binaries
@pytest.mark.real_binaries
@pytest.mark.skipif(sys.platform != "win32", reason="Windows system binaries")
@pytest.mark.parametrize("name", ["notepad.exe", "cmd.exe"])
def test_real_windows_executables(plugin_registry, name):
    path = os.path.join(SYSTEM32, name)
    if not os.path.isfile(path):
        pytest.skip(f"{path} not present")
    registry = plugin_registry(PLUGIN, allowed_roots=(SYSTEM32,))
    exports = registry.dispatch("hashforge.list_exports", {"path": path})
    assert exports["ok"] is True, exports["error"]
    assert exports["data"]["machine"] in ("0x8664", "0xaa64") and exports["data"]["pe32_plus"] is True
    # The corpus: kernel32.dll's own export names, as the plugin builds it from a DLL the user supplies.
    core = {module: plugins.import_core(PLUGIN, "hashforge", module)
            for module in ("algorithms", "corpus", "resolver", "scanner", "pe_exports")}
    with open(os.path.join(SYSTEM32, "kernel32.dll"), "rb") as handle:
        kernel32 = [{"module": "kernel32.dll", "names": list(core["pe_exports"].parse_pe_exports(handle.read()).names)}]
    tables = registry.dispatch("hashforge.find_tables", {"path": path, "algorithms": FAST, "exports": kernel32})
    assert tables["ok"] is True, tables["error"]
    assert tables["data"]["file"]["format"] == "pe" and tables["meta"]["bytes_read"] > 100_000
    assert tables["data"]["tables"]["total"] == 0  # a clean system executable holds no API-hash table
    # Cross-check against the plugin's own pipeline (bn_adapter.scan_view: scan_tables_with + Resolver.resolve_word)
    # run directly on the same bytes.
    with open(path, "rb") as handle:
        data = handle.read()
    builder = core["corpus"].CorpusBuilder(core["corpus"].merge_exports([(item["module"], item["names"])
                                                                         for item in kernel32]),
                                           [core["algorithms"].BUILTIN_ALGORITHMS[name] for name in FAST])
    resolver = core["resolver"].Resolver(builder.build_lookup())
    expected = sorted(((hit.offset, hit.count, hit.word_size) for size in (4, 8)
                       for hit in core["scanner"].scan_tables_with(data, size, resolver.resolve_word, min_run=3)))
    got = [(item["file_offset"], item["count"], item["word_size"]) for item in tables["data"]["tables"]["items"]]
    assert got == expected
    assert tables["data"]["corpus"]["entries"] == len(builder.build_lookup())
    assert exports["data"]["export_count"] == len(core["pe_exports"].parse_pe_exports(data).names)


@requires_real_binaries
@pytest.mark.real_binaries
@pytest.mark.skipif(sys.platform != "win32", reason="Windows system binaries")
def test_real_kernel32_exports_resolve_back(plugin_registry):
    path = os.path.join(SYSTEM32, "kernel32.dll")
    registry = plugin_registry(PLUGIN, allowed_roots=(SYSTEM32,))
    exports = registry.dispatch("hashforge.list_exports", {"path": path, "algorithms": ["ror13"], "limit": 2000})
    data = exports["data"]
    assert data["module"] == "kernel32.dll" and data["export_count"] > 1000
    by_name = {item["name"]: item["hashes"]["ror13"] for item in data["exports"]["items"]}
    assert by_name["LoadLibraryA"] == "0xec0e4e8e"


def test_signed_constant_parser_rejects_what_the_schema_lets_through():
    from bn_orchestrator.errors import InputError

    assert adapter._signed(" -0x10 ", "v") == -16 and adapter._signed("42", "v") == 42
    with pytest.raises(InputError, match="must be an integer"):
        adapter._signed("0xZZ", "v")
