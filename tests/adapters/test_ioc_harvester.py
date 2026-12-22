"""ioc-harvester adapter tests (need an ioc-harvester checkout: see ``ioc_registry``).

The registry used here holds only this adapter's tools, so the tests do not depend on which other adapters exist;
calls still go through ``Registry.dispatch`` (validation, loading, data_schema enforcement, finalization).
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
import time
from types import SimpleNamespace

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import ioc_harvester as adapter
from bn_orchestrator.adapters.base import StrictValidator, ToolSpec
from bn_orchestrator.config import Config
from bn_orchestrator.manifest import validate_fragment
from bn_orchestrator.registry import Registry
from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REPO_ROOT, REQUIRE_PLUGINS
from fixtures.builders import build_elf_header, build_tiny_pe
from realbin import requires_real_binaries, system_binaries

TOOL_NAMES = ["ioc-harvester.scan", "ioc-harvester.scan_strings", "ioc-harvester.find_iocs", "ioc-harvester.decode_ipv4"]
MANIFEST = os.path.join(REPO_ROOT, "bn_orchestrator", "manifest", "ioc-harvester.json")

URL = b"http://update.badsite.net/payload.bin"
URL_OFFSET = 0x210
WIDE_IP_OFFSET = 0x301  # odd: found only by the second UTF-16LE alignment
WIDE_IP = "45.33.32.156"
REAL_IMPORT_CORE = plugins.import_core


# ---------------------------------------------------------------------------
# fixtures and builders
# ---------------------------------------------------------------------------

@pytest.fixture
def ioc_registry(tmp_path):
    """A registry with only this adapter's tools, whose plugin roots hold the ioc-harvester checkout."""

    def build(**overrides) -> Registry:
        manager = plugins.PluginManager(PLUGIN_ROOTS)
        if manager.package_dir(adapter.PLUGIN_ID) is None:
            message = "plugin checkout not found: ioc-harvester (set BN_EXTENSIONS_PATH)"
            if REQUIRE_PLUGINS:
                pytest.fail(message)
            pytest.skip(message)
        settings = dict(extension_paths=PLUGIN_ROOTS, allowed_roots=(FIXTURES_DIR, str(tmp_path)), include_timing=False)
        settings.update(overrides)
        config = Config(**settings)
        plugins.configure(config.extension_paths)
        return Registry(adapter.TOOLS, config)

    return build


@pytest.fixture
def bare_registry(tmp_path):
    """This adapter's tools without any plugin root: every call must answer plugin_unavailable."""
    return Registry(adapter.TOOLS, Config(allowed_roots=(FIXTURES_DIR, str(tmp_path)), include_timing=False))


@pytest.fixture
def plugin_bn_adapter(ioc_registry, monkeypatch):
    """The plugin's own ``bn_adapter`` module, loaded beside its core with a minimal ``binaryninja`` stand-in.

    The tools must produce what the plugin's commands produce; comparing against the plugin's real adapter (not a
    re-implementation in the test) proves the tool calls the same core functions with the same arguments.
    """
    ioc_registry()
    harvest = plugins.import_core(adapter.PLUGIN_ID, adapter.PACKAGE, "harvest")
    package = sys.modules[harvest.__name__.rsplit(".core.", 1)[0]]
    kinds = SimpleNamespace(AsciiString="AsciiString", Utf8String="Utf8String", Utf16String="Utf16String",
                            Utf32String="Utf32String")
    monkeypatch.setitem(sys.modules, "binaryninja", SimpleNamespace(StringType=kinds))
    name = package.__name__ + ".bn_adapter"
    spec = importlib.util.spec_from_file_location(name, os.path.join(package.__path__[0], "bn_adapter.py"))
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, name, module)
    spec.loader.exec_module(module)
    # the plugin adapter's own config module: options must be HarvestOptions of the core it imported
    return SimpleNamespace(module=module, default_options=module.config.options_from_values()[0])


class MemoryView:
    """The two BinaryView calls the plugin's adapter makes: ``read`` and ``get_strings``."""

    def __init__(self, data: bytes, base: int = 0, strings=()):
        self.data, self.base, self.strings = data, base, list(strings)

    def read(self, address, length):
        return self.data[address - self.base:address - self.base + length]

    def get_strings(self):
        return self.strings


def as_tuples(items, position):
    return [(item["type"], item["value"], item[position] if isinstance(item[position], int) else int(item[position], 16),
             item["confidence"], item["raw"]) for item in items]


def core_tuples(iocs):
    return [(ioc.type, ioc.value, ioc.offset, ioc.confidence, ioc.raw) for ioc in iocs]


def scan_all(registry, path):
    items, offset = [], 0
    while offset is not None:
        result = scan(registry, path, limit=1000, offset=offset)
        assert result["ok"] is True, result["error"]
        items += result["data"]["iocs"]["items"]
        offset = result["data"]["iocs"]["next_offset"]
    return items


def sample_pe() -> bytes:
    """tiny_pe.bin with an ASCII URL and a UTF-16LE IPv4 address (odd offset) written into its .text padding."""
    data = bytearray(build_tiny_pe())
    data[URL_OFFSET:URL_OFFSET + len(URL)] = URL
    wide = WIDE_IP.encode("utf-16-le")
    data[WIDE_IP_OFFSET:WIDE_IP_OFFSET + len(wide)] = wide
    return bytes(data)


def write(tmp_path, name, content: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(content)
    return str(path)


def scan(registry, path, **arguments):
    arguments["path"] = path
    return registry.dispatch("ioc-harvester.scan", arguments)


def by_type(result):
    out = {}
    for item in result["data"]["iocs"]["items"]:
        out.setdefault(item["type"], []).append(item)
    return out


# ---------------------------------------------------------------------------
# tool specifications and the manifest
# ---------------------------------------------------------------------------

def test_tool_specs_are_valid():
    assert [spec.name for spec in adapter.TOOLS] == TOOL_NAMES
    requirements = {spec.name: spec.requirement for spec in adapter.TOOLS}
    assert requirements == {
        "ioc-harvester.scan": "raw_bytes",
        "ioc-harvester.scan_strings": "bn_analysis",
        "ioc-harvester.find_iocs": "none",
        "ioc-harvester.decode_ipv4": "none",
    }
    for spec in adapter.TOOLS:
        assert isinstance(spec, ToolSpec) and spec.plugin == adapter.PLUGIN_ID
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert spec.input_schema["additionalProperties"] is False
        assert len(spec.name) <= 40
        if spec.requirement == "bn_analysis":
            assert spec.bn_sources and "bn_strings" in spec.bn_sources
        else:
            assert spec.bn_sources == ()
    assert adapter.PACKAGE == plugins.KNOWN_PLUGINS[adapter.PLUGIN_ID]


def test_manifest_lists_exactly_the_tools():
    with open(MANIFEST, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw and raw.endswith(b"\n")
    fragment = validate_fragment(json.loads(raw.decode("utf-8")), "ioc-harvester.json")
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in adapter.TOOLS}
    assert fragment["source"] == {"repo": "y637F9QQ2x/ioc-harvester", "ref": "1.0.4"}


def test_adapter_constants_agree_with_the_core(ioc_registry):
    ioc_registry()
    models = plugins.import_core(adapter.PLUGIN_ID, adapter.PACKAGE, "models")
    config = plugins.import_core(adapter.PLUGIN_ID, adapter.PACKAGE, "config")
    decoding = plugins.import_core(adapter.PLUGIN_ID, adapter.PACKAGE, "decoding")
    assert adapter.IOC_TYPES == tuple(models.IOC_TYPES)
    assert config.DEFAULT_MIN_CONFIDENCE == 0.4
    assert set(adapter.STRING_ENCODINGS.values()) <= set(decoding.SUPPORTED_ENCODINGS)


@pytest.mark.parametrize(
    "name, arguments",
    [
        ("ioc-harvester.scan", {"path": os.path.join(FIXTURES_DIR, "tiny_pe.bin")}),
        ("ioc-harvester.scan_strings", {"analysis": {"strings": []}}),
        ("ioc-harvester.find_iocs", {"text": "http://a.badsite.net"}),
        ("ioc-harvester.decode_ipv4", {"value": 1}),
    ],
)
def test_missing_plugin_still_lists_the_tools(bare_registry, name, arguments):
    assert bare_registry.get(name) is not None
    result = bare_registry.dispatch(name, arguments)
    assert result["ok"] is False and result["error"]["code"] == "plugin_unavailable"


# ---------------------------------------------------------------------------
# ioc-harvester.scan
# ---------------------------------------------------------------------------

def test_scan_finds_ascii_and_wide_iocs_at_their_file_offsets(ioc_registry, tmp_path):
    content = sample_pe()
    result = scan(ioc_registry(), write(tmp_path, "sample.exe", content))
    assert result["ok"] is True, result["error"]
    data = result["data"]
    found = by_type(result)
    url = found["url"][0]
    assert url["value"] == URL.decode() and url["file_offset"] == URL_OFFSET
    assert url["defanged"] == "hxxp://update[.]badsite[.]net/payload[.]bin" and url["raw"] == URL.decode()
    assert content[url["file_offset"]:url["file_offset"] + len(url["raw"])] == URL
    ip = found["ipv4"][0]
    assert ip["value"] == WIDE_IP and ip["file_offset"] == WIDE_IP_OFFSET
    assert {item["value"] for item in found["domain"]} == {"update.badsite.net"}
    assert data["counts"]["url"] == 1 and data["counts"]["ipv4"] == 1 and data["counts"]["md5"] == 0
    assert data["total"] == data["iocs"]["total"] == len(data["iocs"]["items"])
    assert data["window"] == {"file_offset": 0, "size": 1024, "file_size": 1024, "end_of_file": True,
                              "next_file_offset": None}
    assert data["views"] == [{"encoding": "ascii", "file_offset": 0}, {"encoding": "utf-16-le", "file_offset": 0},
                             {"encoding": "utf-16-le", "file_offset": 1}]
    assert data["options"] == {"types": list(adapter.IOC_TYPES), "min_confidence": 0.4, "include_non_public": False,
                               "dedupe": True}
    assert data["complete"] is True
    meta = result["meta"]
    assert meta["bytes_read"] == 1024 and meta["truncated"] is False and meta["inputs"][0]["format"] == "pe"


def test_scan_handles_any_format(ioc_registry, tmp_path):
    registry = ioc_registry()
    elf = build_elf_header() + b"\0" * 16 + b"connect to evil-c2.badsite.org now\0"
    result = scan(registry, write(tmp_path, "x.elf", elf))
    assert result["ok"] is True and result["meta"]["inputs"][0]["format"] == "elf"
    assert [item["value"] for item in by_type(result)["domain"]] == ["evil-c2.badsite.org"]


def test_scan_of_garbage_is_an_honest_empty_answer(ioc_registry, tmp_path):
    garbage = bytes((index * 167 + 13) % 256 for index in range(4096))
    result = scan(ioc_registry(), write(tmp_path, "garbage.bin", garbage))
    assert result["ok"] is True and result["data"]["total"] == 0
    assert any("no IOC was found" in warning for warning in result["warnings"])
    assert result["data"]["complete"] is True


def test_scan_of_an_empty_file(ioc_registry, tmp_path):
    registry = ioc_registry()
    path = write(tmp_path, "empty.bin", b"")
    result = scan(registry, path)
    assert result["ok"] is True and result["data"]["total"] == 0 and result["data"]["views"] == []
    assert result["data"]["window"]["size"] == 0 and result["data"]["window"]["end_of_file"] is True
    assert any("is empty" in warning for warning in result["warnings"])
    beyond = scan(registry, path, file_offset=5)
    assert beyond["error"]["code"] == "invalid_input" and "which is empty" in beyond["error"]["message"]


def test_scan_of_a_truncated_file(ioc_registry, tmp_path):
    """A PE cut in the middle of the URL: the cut URL is still reported as far as it goes, nothing fails."""
    cut = sample_pe()[:URL_OFFSET + 20]  # "http://update.badsit"
    result = scan(ioc_registry(), write(tmp_path, "cut.exe", cut))
    assert result["ok"] is True, result["error"]
    assert result["data"]["window"]["file_size"] == len(cut)
    assert all(item["file_offset"] + len(item["raw"]) <= len(cut) for item in result["data"]["iocs"]["items"])


def test_scan_rejects_an_offset_beyond_the_file(ioc_registry, tmp_path):
    result = scan(ioc_registry(), write(tmp_path, "s.exe", sample_pe()), file_offset=1024)
    assert result["error"]["code"] == "invalid_input" and "beyond the end" in result["error"]["message"]


def test_scan_windows_and_overlap(ioc_registry, tmp_path):
    registry = ioc_registry()
    content = bytearray(20_000)
    content[15_000:15_000 + len(URL)] = URL
    path = write(tmp_path, "big.bin", bytes(content))
    first = scan(registry, path, max_bytes=10_000)
    window = first["data"]["window"]
    assert window["end_of_file"] is False and window["next_file_offset"] == 10_000 - adapter.SCAN_OVERLAP
    assert first["data"]["complete"] is False and first["meta"]["truncated"] is True
    assert any("file_offset=5392" in warning for warning in first["warnings"])
    second = scan(registry, path, file_offset=window["next_file_offset"], max_bytes=16_000)
    assert second["data"]["window"]["end_of_file"] is True
    assert by_type(second)["url"][0]["file_offset"] == 15_000
    small = scan(registry, path, max_bytes=100)
    assert small["data"]["window"]["next_file_offset"] == 50  # a small window overlaps the next by half
    assert any("overlap by only 50 bytes" in warning for warning in small["warnings"])
    one = scan(registry, path, max_bytes=1)
    assert one["data"]["window"]["next_file_offset"] == 1  # too small a window to overlap
    assert any("too small to overlap" in warning for warning in one["warnings"])


def scan_windows(registry, path, max_bytes):
    """Every IOC of the file, gathered window by window the way the truncation note tells a caller to."""
    items, file_offset, calls = [], 0, 0
    while file_offset is not None:
        result = scan(registry, path, file_offset=file_offset, max_bytes=max_bytes, limit=1000)
        assert result["ok"] is True, result["error"]
        assert result["data"]["iocs"]["next_offset"] is None
        assert result["data"]["total"] == sum(result["data"]["counts"].values())
        items += result["data"]["iocs"]["items"]
        next_file_offset = result["data"]["window"]["next_file_offset"]
        assert next_file_offset is None or next_file_offset > file_offset
        file_offset = next_file_offset
        calls += 1
    return items, calls


def window_keys(items):
    return sorted((item["type"], item["value"], item["file_offset"]) for item in items)


def test_scan_windows_report_an_ioc_cut_at_a_window_end_once_and_whole(ioc_registry, tmp_path):
    """An IOC cut by a window's end is left to the next window, which sees it whole, and is never listed twice."""
    registry = ioc_registry()
    url = b"http://evil.example.com/payload.exe"
    content = bytearray(20_100)
    content[20_000 - 22:20_000 - 22 + len(url)] = url  # the first window ends after "http://evil.example.co"
    path = write(tmp_path, "cut.bin", bytes(content))
    first = scan(registry, path, max_bytes=20_000, limit=1000)
    next_file_offset = first["data"]["window"]["next_file_offset"]
    assert next_file_offset == 20_000 - adapter.SCAN_OVERLAP
    assert first["data"]["total"] == 0 and first["data"]["counts"] == {name: 0 for name in adapter.IOC_TYPES}
    assert all(item["file_offset"] < next_file_offset for item in first["data"]["iocs"]["items"])
    items, calls = scan_windows(registry, path, 20_000)
    assert calls == 2
    whole = scan(registry, path, limit=1000)
    assert whole["data"]["window"]["end_of_file"] is True
    assert window_keys(items) == window_keys(whole["data"]["iocs"]["items"])
    assert [item["value"] for item in items if item["type"] == "url"] == [url.decode()]


def test_small_scan_windows_still_overlap(ioc_registry, tmp_path):
    """A window of 2 * SCAN_OVERLAP bytes or less overlaps the next by half, so an IOC at its end is not lost."""
    registry = ioc_registry()
    url = b"http://evil.example.com/a"
    content = bytearray(8_000)
    content[4_080:4_080 + len(url)] = url  # straddles the end of the first 4096-byte window
    path = write(tmp_path, "small.bin", bytes(content))
    first = scan(registry, path, max_bytes=4_096)
    assert first["data"]["window"]["next_file_offset"] == 2_048
    assert not [item for item in first["data"]["iocs"]["items"] if item["type"] == "url"]
    items, calls = scan_windows(registry, path, 4_096)
    assert calls == 3
    assert [(item["value"], item["file_offset"]) for item in items if item["type"] == "url"] == [(url.decode(), 4_080)]


def test_scan_window_overlap_covers_the_longest_wide_url(ioc_registry, tmp_path):
    """A UTF-16LE URL with the longest body the core accepts (4112 bytes) is found whole across windows."""
    registry = ioc_registry()
    body = "evil.example.com/" + "a" * (2_048 - len("evil.example.com/"))
    url = "https://" + body
    wide = url.encode("utf-16-le")
    assert len(wide) == 4_112
    content = bytearray(30_000)
    position = 20_000 - 4_100  # starts 4100 bytes before the first window's end
    content[position:position + len(wide)] = wide
    path = write(tmp_path, "wide.bin", bytes(content))
    items, calls = scan_windows(registry, path, 20_000)
    assert calls == 2
    whole = scan(registry, path, limit=1000)
    assert window_keys(items) == window_keys(whole["data"]["iocs"]["items"])
    assert [(item["value"], item["file_offset"]) for item in items if item["type"] == "url"] == [(url, position)]


@pytest.mark.parametrize(
    "ioc, before, wide",
    [
        (b"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", 24, False),  # tail reads as a SHA-1
        (b"attacker.person@evil-domain.com", 5, False),  # tail reads as another e-mail address
        (b"http://update.badsite.net/dir/evil.example.org/payload.exe", 10, False),  # tail reads as a domain
        (b"http://update.badsite.net/dir/evil.example.org/payload.exe", 3, False),  # host derived from the URL
        ("https://w2112.example2112.org/x".encode("utf-16-le"), 13, True),  # host starts 3 bytes into the window
    ],
)
def test_scan_windows_ignore_the_tail_of_an_ioc_cut_at_a_window_start(ioc_registry, tmp_path, ioc, before, wide):
    """A window that starts inside an IOC reports neither its tail as a made-up IOC nor less than a whole scan."""
    registry = ioc_registry()
    next_file_offset = 20_000 - adapter.SCAN_OVERLAP
    content = bytearray(30_000)
    position = next_file_offset - before
    content[position:position + len(ioc)] = ioc
    path = write(tmp_path, "start.bin", bytes(content))
    second = scan(registry, path, file_offset=next_file_offset, max_bytes=20_000, limit=1000)
    assert all(item["file_offset"] >= next_file_offset for item in second["data"]["iocs"]["items"])
    items, calls = scan_windows(registry, path, 20_000)
    assert calls == 2
    whole = scan(registry, path, limit=1000)
    assert whole["data"]["total"] >= 1
    assert window_keys(items) == window_keys(whole["data"]["iocs"]["items"])
    text = ioc.decode("utf-16-le" if wide else "ascii").lower()
    assert any(item["value"] == text and item["file_offset"] == position for item in items)


def test_scan_window_start_keeps_dedupe_and_options(ioc_registry, tmp_path):
    """The rescan of a window's start reports each value once, at its first offset in the window, with the options."""
    registry = ioc_registry()
    start = 20_000
    content = bytearray(40_000)
    content[start - 100:start - 100 + 9] = b"8.8.4.4  "  # before the window: not reported by it
    for position in (start + 10, start + 50, start + 5_000):  # the last one past the rescanned start
        content[position:position + 7] = b"8.8.4.4"
    content[start + 30:start + 38] = b"10.1.2.3"
    path = write(tmp_path, "dedupe.bin", bytes(content))
    default = scan(registry, path, file_offset=start, max_bytes=10_000, types=["ipv4"])
    found = [(item["value"], item["file_offset"]) for item in default["data"]["iocs"]["items"]]
    assert found == [("8.8.4.4", start + 10)]
    every = scan(registry, path, file_offset=start, max_bytes=10_000, types=["ipv4"], dedupe=False,
                 include_non_public=True)
    assert [(item["value"], item["file_offset"]) for item in every["data"]["iocs"]["items"]] == [
        ("8.8.4.4", start + 10),
        ("10.1.2.3", start + 30),
        ("8.8.4.4", start + 50),
        ("8.8.4.4", start + 5_000),
    ]
    assert every["data"]["counts"]["ipv4"] == every["data"]["total"] == 4


def test_scan_options_reach_the_core(ioc_registry, tmp_path):
    registry = ioc_registry()
    text = b"x http://a.badsite.net/ y 10.1.2.3 z http://a.badsite.net/ w 8.8.4.4 "
    path = write(tmp_path, "opts.bin", text)
    default = scan(registry, path)
    assert [item["value"] for item in by_type(default)["ipv4"]] == ["8.8.4.4"]  # private address dropped
    assert len(by_type(default)["url"]) == 1  # deduplicated
    wide = scan(registry, path, include_non_public=True, dedupe=False, types=["ipv4", "url"])
    assert [item["value"] for item in by_type(wide)["ipv4"]] == ["10.1.2.3", "8.8.4.4"]
    assert len(by_type(wide)["url"]) == 2 and "domain" not in by_type(wide)
    assert wide["data"]["options"]["types"] == ["url", "ipv4"] and wide["data"]["options"]["dedupe"] is False
    strict = scan(registry, path, min_confidence=0.95)
    assert strict["data"]["total"] == 0 and strict["data"]["options"]["min_confidence"] == 0.95


def test_scan_encodings_and_tiny_windows(ioc_registry, tmp_path):
    registry = ioc_registry()
    path = write(tmp_path, "s.exe", sample_pe())
    ascii_only = scan(registry, path, encodings=["ascii"])
    assert ascii_only["data"]["views"] == [{"encoding": "ascii", "file_offset": 0}]
    assert "ipv4" not in by_type(ascii_only)
    wide_only = scan(registry, path, encodings=["utf-16-le"])
    assert "url" not in by_type(wide_only) and by_type(wide_only)["ipv4"][0]["file_offset"] == WIDE_IP_OFFSET
    one = scan(registry, path, max_bytes=1)
    assert [view["encoding"] for view in one["data"]["views"]] == ["ascii"]
    two = scan(registry, path, max_bytes=2)
    assert [view["file_offset"] for view in two["data"]["views"]] == [0, 0]


def test_scan_pages_the_iocs(ioc_registry, tmp_path):
    registry = ioc_registry()
    path = write(tmp_path, "s.exe", sample_pe())
    result = scan(registry, path, limit=1)
    page = result["data"]["iocs"]
    assert page["returned"] == 1 and page["next_offset"] == 1 and page["total"] == result["data"]["total"] > 1
    assert result["meta"]["truncated"] is True and result["data"]["complete"] is True
    rest = scan(registry, path, offset=1, limit=1000)
    assert rest["data"]["iocs"]["returned"] == page["total"] - 1


def test_scan_matches_the_plugins_selection_scan(ioc_registry, plugin_bn_adapter, tmp_path):
    """scan == bn_adapter.harvest_range (the plugin's "Harvest IOCs from selection") over the whole file."""
    registry = ioc_registry()
    content = sample_pe() + b"\0mail ops@badsite.net, hash 9e107d9d372bb6826bd81d3542a419d6, HKCU\\Software\\X\0"
    path = write(tmp_path, "cross.exe", content)
    expected = plugin_bn_adapter.module.harvest_range(MemoryView(content), 0, len(content),
                                                      plugin_bn_adapter.default_options)
    assert len(expected.iocs) >= 6
    assert as_tuples(scan_all(registry, path), "file_offset") == core_tuples(expected.iocs)
    for options in ({"include_non_public": True, "dedupe": False}, {"types": ["md5", "email"], "min_confidence": 0}):
        plugin_options = plugin_bn_adapter.module.config.options_from_values(**options)[0]
        wanted = plugin_bn_adapter.module.harvest_range(MemoryView(content), 0, len(content), plugin_options)
        result = scan(registry, path, limit=1000, **options)
        assert as_tuples(result["data"]["iocs"]["items"], "file_offset") == core_tuples(wanted.iocs), options


def test_scan_strings_matches_the_plugins_string_harvest(ioc_registry, plugin_bn_adapter):
    """scan_strings == bn_adapter.harvest_view (the plugin's "Harvest IOCs from strings") on the same table."""
    base = 0x140000000
    table = [
        (0x3000, "http://update.badsite.net/gate.php?id=%s", "AsciiString", "latin-1"),
        (0x3200, "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater", "Utf16String", "utf-16-le"),
        (0x3400, "C:\\ProgramData\\svch0st\\svch0st.exe", "Utf16String", "utf-16-le"),
        (0x3500, "admin@evil-corp.org 185.220.101.4:443", "AsciiString", "latin-1"),
        (0x3600, "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq", "AsciiString", "latin-1"),
        (0x3700, "d41d8cd98f00b204e9800998ecf8427e", "AsciiString", "latin-1"),
        (0x3800, "caf\u00e9 https://c2.badsite.org/\u00fcpdate", "Utf8String", "utf-8"),
        (0x3900, "2001:4860:4860::8888", "Utf32String", "utf-32-le"),
        (0x3A00, "Mozilla/5.0 (Windows NT 10.0; Win64; x64)", "AsciiString", "latin-1"),
    ]
    memory = bytearray(0x4000)
    references = []
    for offset, text, kind, encoding in table:
        raw = text.encode(encoding)
        memory[offset:offset + len(raw)] = raw
        references.append(SimpleNamespace(start=base + offset, length=len(raw), type=kind))
    view = MemoryView(bytes(memory), base, references)
    expected = plugin_bn_adapter.module.harvest_view(view, plugin_bn_adapter.default_options)
    supplied = [{"address": hex(base + offset), "value": text, "encoding": kind} for offset, text, kind, _ in table]
    result = scan_strings(ioc_registry(), supplied, limit=1000)
    assert result["ok"] is True, result["error"]
    assert len(expected.iocs) >= 10
    assert as_tuples(result["data"]["iocs"]["items"], "address") == core_tuples(expected.iocs)
    assert {item["type"] for item in result["data"]["iocs"]["items"]} >= {
        "url", "domain", "ipv4", "ipv6", "email", "btc_address", "md5", "registry_key", "file_path"}


def test_scan_input_errors(ioc_registry, tmp_path):
    registry = ioc_registry()
    missing = scan(registry, str(tmp_path / "nope.bin"))
    assert missing["error"]["code"] == "file_not_found"
    bad_type = scan(registry, write(tmp_path, "s.exe", sample_pe()), types=["phone_number"])
    assert bad_type["error"]["code"] == "invalid_input" and "$.types[0]" in bad_type["error"]["message"]
    too_big = scan(registry, str(tmp_path / "s.exe"), max_bytes=adapter.MAX_SCAN_BYTES + 1)
    assert too_big["error"]["code"] == "invalid_input"


# ---------------------------------------------------------------------------
# ioc-harvester.scan_strings
# ---------------------------------------------------------------------------

STRINGS = [
    {"address": "0x140003000", "value": "http://update.badsite.net/get?id=1", "encoding": "AsciiString",
     "refs": [{"from": "0x140001234", "function": "0x140001200"}, {"from": 5368713780}]},
    {"address": 5368721664, "value": "C:\\Users\\Public\\x.exe contact a@b-corp.com", "encoding": "Utf16String"},
    {"address": "0x140003200", "value": "plain text without indicators"},
]


def scan_strings(registry, strings, **arguments):
    arguments["analysis"] = {"strings": strings}
    return registry.dispatch("ioc-harvester.scan_strings", arguments)


def test_scan_strings_maps_iocs_to_addresses_strings_and_refs(ioc_registry):
    result = scan_strings(ioc_registry(), STRINGS)
    assert result["ok"] is True, result["error"]
    found = by_type(result)
    url = found["url"][0]
    assert url["address"] == "0x140003000" and url["string_address"] == "0x140003000"
    assert url["refs"] == [{"from": "0x140001234", "function": "0x140001200"}, {"from": "0x140001234", "function": None}]
    domain = found["domain"][0]
    assert domain["value"] == "update.badsite.net" and domain["address"] == "0x140003007"
    path = found["file_path"][0]
    assert path["address"] == "0x140003100" and path["refs"] == []
    email = found["email"][0]  # 30 UTF-16 characters after the string start: 60 bytes
    assert email["address"] == hex(0x140003100 + 60) and email["string_address"] == "0x140003100"
    assert result["data"]["strings"] == {"supplied": 3, "scanned": 3, "skipped_empty": 0, "not_latin1": 0}
    assert result["meta"]["analysis_source"] == "caller_supplied" and result["meta"]["bytes_read"] == 0


@pytest.mark.parametrize(
    "encoding, prefix, expected_offset",
    [
        ("utf-8", "\u00e9 ", 3),  # e-acute is 2 bytes in UTF-8
        ("Utf8String", "\U0001f600 ", 5),  # an astral character is 4 bytes in UTF-8
        ("utf-16-be", "ab ", 6),
        ("Utf16String", "\U0001f600 ", 6),  # a surrogate pair is 4 bytes in UTF-16
        ("Utf32String", "ab ", 12),
        ("utf-32-be", "\u00e9 ", 8),
        ("latin-1", "\u00e9 ", 2),
    ],
)
def test_scan_strings_byte_offsets_follow_the_encoding(ioc_registry, encoding, prefix, expected_offset):
    strings = [{"address": 0x1000, "value": prefix + "http://x.badsite.net/", "encoding": encoding}]
    result = scan_strings(ioc_registry(), strings)
    assert result["ok"] is True, result["error"]
    assert by_type(result)["url"][0]["address"] == hex(0x1000 + expected_offset)


def test_scan_strings_reads_non_latin1_ascii_strings_as_utf8(ioc_registry):
    strings = [{"address": 0x1000, "value": "\u20ac http://x.badsite.net/"}]  # the euro sign is 3 bytes in UTF-8
    result = scan_strings(ioc_registry(), strings)
    assert result["ok"] is True and result["data"]["strings"]["not_latin1"] == 1
    assert by_type(result)["url"][0]["address"] == hex(0x1000 + 4)
    assert any("beyond U+00FF" in warning for warning in result["warnings"])


def test_scan_strings_keeps_undecodable_utf8_bytes(ioc_registry):
    strings = [
        {"address": 0x1000, "value": "\udcff http://x.badsite.net/", "encoding": "utf-8"},  # one escaped byte
        {"address": 0x2000, "value": "\ud800 http://y.badsite.net/", "encoding": "utf-8"},  # a lone surrogate
    ]
    result = scan_strings(ioc_registry(), strings)
    assert result["ok"] is True, result["error"]
    addresses = {item["value"]: item["address"] for item in by_type(result)["url"]}
    assert addresses == {"http://x.badsite.net/": "0x1002", "http://y.badsite.net/": "0x2004"}


def test_scan_strings_empty_inputs(ioc_registry):
    registry = ioc_registry()
    none = scan_strings(registry, [])
    assert none["ok"] is True and none["data"]["total"] == 0
    assert any("no strings were supplied" in warning for warning in none["warnings"])
    blank = scan_strings(registry, [{"address": 0, "value": ""}])
    assert blank["data"]["strings"] == {"supplied": 1, "scanned": 0, "skipped_empty": 1, "not_latin1": 0}
    plain = scan_strings(registry, [STRINGS[2]])
    assert plain["data"]["total"] == 0 and any("not covered" in warning for warning in plain["warnings"])


def test_scan_strings_rejects_bad_analysis(ioc_registry):
    registry = ioc_registry()
    overflow = scan_strings(registry, [{"address": "0xffffffffffffffff", "value": "ab"}])
    assert overflow["error"]["code"] == "invalid_input"
    assert "$.analysis.strings[0] runs past the end" in overflow["error"]["message"]
    missing = scan_strings(registry, [{"address": 0}])
    assert missing["error"]["code"] == "invalid_input" and "$.analysis.strings[0]" in missing["error"]["message"]
    unknown = scan_strings(registry, [{"address": 0, "value": "x", "encoding": "ebcdic"}])
    assert unknown["error"]["code"] == "invalid_input"
    extra = registry.dispatch("ioc-harvester.scan_strings", {"analysis": {"strings": [], "il": []}})
    assert extra["error"]["code"] == "invalid_input"


def test_scan_strings_pages(ioc_registry):
    result = scan_strings(ioc_registry(), STRINGS, limit=2, offset=1)
    page = result["data"]["iocs"]
    assert page["returned"] == 2 and page["offset"] == 1 and result["meta"]["truncated"] is True


def test_containing_string_lookup():
    spans = [(0x30, 0x40, 1), (0x10, 0x20, 0)]
    addresses = [0x3F, 0x15, 0x25, 0x05, 0x40]
    assert adapter._containing_strings(spans, addresses) == [1, 0, None, None, None]
    assert adapter._containing_strings([], [1]) == [None] and adapter._containing_strings(spans, []) == []


def test_containing_string_lookup_with_deep_nesting():
    """An outer string far behind many short strings it contains is still found; the innermost string wins."""
    spans = [(0x1000, 0x9000, 0)] + [(0x1000 + 0x10 * i, 0x1008 + 0x10 * i, i + 1) for i in range(100)]
    addresses = [0x1004, 0x100C, 0x1FFC, 0x8FFF, 0x9000]
    assert adapter._containing_strings(spans, addresses) == [1, 0, 0, 0, None]
    duplicates = [(0x10, 0x20, 3), (0x10, 0x20, 2)]
    assert adapter._containing_strings(duplicates, [0x11]) == [2]  # equal spans: the earliest supplied


def test_scan_strings_maps_iocs_in_overlapping_strings(ioc_registry):
    outer = "x " * 40 + "http://deep.badsite.net/"
    strings = [{"address": 0x1000, "value": outer, "refs": [{"from": 0x500}]}]
    strings += [{"address": 0x1000 + 2 * index, "value": "x"} for index in range(1, 30)]  # 29 one-byte strings inside
    result = scan_strings(ioc_registry(), strings)
    assert result["ok"] is True, result["error"]
    url = by_type(result)["url"][0]
    assert url["address"] == hex(0x1000 + 80) and url["string_address"] == "0x1000"
    assert url["refs"] == [{"from": "0x500", "function": None}]


# ---------------------------------------------------------------------------
# ioc-harvester.find_iocs
# ---------------------------------------------------------------------------

def test_find_iocs_refangs_and_reports_offsets(ioc_registry):
    text = "beacon to hxxp://evil[.]example[.]com/a.php from 8.8.8.8 and HKLM\\Software\\Run"
    registry = ioc_registry()
    result = registry.dispatch("ioc-harvester.find_iocs", {"text": text, "refang": True})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["refanged"] is True and data["text_length"] == len(text) - 4  # two "[.]" -> "."; hxxp -> http keeps the length
    found = by_type(result)
    assert found["url"][0]["value"] == "http://evil.example.com/a.php" and found["url"][0]["offset"] == 10
    assert found["registry_key"][0]["value"] == "HKEY_LOCAL_MACHINE\\Software\\Run"
    assert found["ipv4"][0]["defanged"] == "8[.]8[.]8[.]8"
    plain = registry.dispatch("ioc-harvester.find_iocs", {"text": text})
    assert "url" not in by_type(plain) and plain["data"]["refanged"] is False


def test_find_iocs_hashes_and_non_ascii_text(ioc_registry):
    digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    text = "\u65e5\u672c sha256=" + digest + " bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"
    result = ioc_registry().dispatch("ioc-harvester.find_iocs", {"text": text})
    found = by_type(result)
    assert found["sha256"][0]["value"] == digest and found["sha256"][0]["offset"] == text.index(digest)
    assert found["btc_address"][0]["offset"] == text.index("bc1q")


def test_find_iocs_refangs_long_texts_piece_by_piece(ioc_registry, monkeypatch):
    """Texts over the core's refang limit are refanged in whitespace-cut pieces with the same result."""
    registry = ioc_registry()
    defang = plugins.import_core(adapter.PLUGIN_ID, adapter.PACKAGE, "defang")
    assert adapter.REFANG_CHUNK_CHARS == defang.MAX_DEFANG_LENGTH
    monkeypatch.setattr(adapter, "REFANG_CHUNK_CHARS", 40)
    text = " ".join(f"hxxps[:]//h{index}[.]badsite[.]com/a[dot]php\tx[at]y(.)org\n" for index in range(30))
    result = registry.dispatch("ioc-harvester.find_iocs", {"text": text, "refang": True, "limit": 1000})
    assert result["ok"] is True, result["error"]
    whole = defang.refang(text)
    assert result["data"]["text_length"] == len(whole)
    urls = by_type(result)["url"]
    assert len(urls) == 30 and all(whole[item["offset"]:].startswith(item["value"]) for item in urls)
    solid = registry.dispatch("ioc-harvester.find_iocs", {"text": "a" * 41 + " b", "refang": True})
    assert solid["error"]["code"] == "invalid_input" and "hold no whitespace" in solid["error"]["message"]
    assert registry.dispatch("ioc-harvester.find_iocs", {"text": "a" * 40, "refang": True})["ok"] is True


def test_find_iocs_refangs_a_text_over_one_mebichar(ioc_registry):
    text = ("filler " * 200_000) + "hxxp://late[.]badsite[.]net/x"
    assert len(text) > adapter.REFANG_CHUNK_CHARS
    result = ioc_registry().dispatch("ioc-harvester.find_iocs", {"text": text, "refang": True, "types": ["url"]})
    assert result["ok"] is True, result["error"]
    assert [item["value"] for item in by_type(result)["url"]] == ["http://late.badsite.net/x"]


def test_pages_are_shortened_to_the_response_limit(ioc_registry, tmp_path):
    registry = ioc_registry(max_response_bytes=64 * 1024)
    text = " ".join(f"http://h{index}.badsite.com/" + "a" * 1500 for index in range(60))
    seen, offset = [], 0
    while offset is not None:
        result = registry.dispatch("ioc-harvester.find_iocs", {"text": text, "types": ["url"], "limit": 1000,
                                                               "offset": offset})
        assert result["ok"] is True, result["error"]
        page = result["data"]["iocs"]
        assert page["limit"] == 1000 and 1 <= page["returned"] < 60
        assert result["meta"]["truncated"] is True and page["truncated"] is True
        if page["next_offset"] is not None:
            assert any(f"offset={page['next_offset']}" in warning for warning in result["warnings"])
        seen += [item["value"] for item in page["items"]]
        offset = page["next_offset"]
    assert len(seen) == len(set(seen)) == 60
    scanned = scan(registry, write(tmp_path, "urls.bin", text.encode()), types=["url"], limit=1000)
    assert scanned["ok"] is True and 1 <= scanned["data"]["iocs"]["returned"] < 60
    one = registry.dispatch("ioc-harvester.find_iocs", {"text": "http://x.badsite.com/" + "a" * 2000, "limit": 1})
    assert one["ok"] is True and one["data"]["iocs"]["returned"] == 1  # a page always holds one item


def test_paging_offsets_stay_json_safe(ioc_registry, tmp_path):
    registry = ioc_registry()
    path = write(tmp_path, "s.exe", sample_pe())
    for name, arguments in (("ioc-harvester.scan", {"path": path, "offset": 2 ** 53}),
                            ("ioc-harvester.scan", {"path": path, "file_offset": 2 ** 53}),
                            ("ioc-harvester.find_iocs", {"text": "x", "offset": 2 ** 60}),
                            ("ioc-harvester.scan_strings", {"analysis": {"strings": []}, "offset": 2 ** 64})):
        result = registry.dispatch(name, arguments)
        assert result["error"]["code"] == "invalid_input", (name, result["error"])
    beyond = registry.dispatch("ioc-harvester.find_iocs", {"text": "8.8.8.8", "offset": 2 ** 53 - 1})
    assert beyond["ok"] is True and beyond["data"]["iocs"]["returned"] == 0


def test_find_iocs_empty_and_garbage(ioc_registry):
    registry = ioc_registry()
    empty = registry.dispatch("ioc-harvester.find_iocs", {"text": ""})
    assert empty["ok"] is True and empty["data"]["total"] == 0 and empty["warnings"] == []
    garbage = registry.dispatch("ioc-harvester.find_iocs", {"text": "\x00\x01 ~~~ 999.1.1.1 a..b @@ ::::"})
    assert garbage["ok"] is True and garbage["data"]["total"] == 0
    assert garbage["warnings"] == ["no IOC was found in the text with these options"]
    wrong = registry.dispatch("ioc-harvester.find_iocs", {"text": 5})
    assert wrong["error"]["code"] == "invalid_input"


# ---------------------------------------------------------------------------
# ioc-harvester.decode_ipv4
# ---------------------------------------------------------------------------

def decode(registry, **arguments):
    return registry.dispatch("ioc-harvester.decode_ipv4", arguments)


def test_decode_ipv4_value(ioc_registry):
    registry = ioc_registry()
    result = decode(registry, value="0x0100007f")
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["input"] == {"kind": "value", "value": "0x100007f", "bytes": None, "address": None}
    assert data["interpretations"] == [
        {"byte_order": "network", "ipv4": "1.0.0.127", "plausible": True},
        {"byte_order": "little_endian", "ipv4": "127.0.0.1", "plausible": True},
    ]
    assert data["port"] is None and data["lines"][0] == "Value: 0x0100007f (16777343)"
    port = decode(registry, value=0x5000)
    assert port["data"]["port"] == {"value": 0x5000, "swapped": 80}
    assert port["data"]["interpretations"][0]["plausible"] is False  # 0.0.80.0


def test_decode_ipv4_bytes(ioc_registry):
    registry = ioc_registry()
    result = decode(registry, data_hex="c0a80101", address="0x401000")
    data = result["data"]
    assert data["input"]["kind"] == "bytes" and data["input"]["address"] == "0x401000"
    assert data["input"]["bytes"] == {"hex": "c0a80101", "size": 4, "truncated": False}
    assert data["interpretations"][0]["ipv4"] == "192.168.1.1"
    assert data["interpretations"][1]["ipv4"] == "1.1.168.192"
    assert data["port"] == {"value": 0xC0A8, "swapped": 0xA8C0}
    assert data["lines"][0] == "Bytes at 0x401000: c0 a8 01 01"
    longer = decode(registry, data_hex="0a0000011f90")
    assert longer["data"]["input"]["address"] is None and longer["warnings"] == [
        "only the first 4 of the 6 bytes were interpreted"
    ]


@pytest.mark.parametrize(
    "arguments, fragment",
    [
        ({}, "exactly one of value"),
        ({"value": 1, "data_hex": "01020304"}, "exactly one of value"),
        ({"value": 1, "address": 0}, "address labels data_hex"),
        ({"value": "4294967296"}, "does not fit in 32 bits"),
        ({"data_hex": "0102"}, "need 4 bytes"),
        ({"data_hex": "010"}, "invalid arguments at $.data_hex"),
        ({"value": 4294967296}, "invalid arguments at $.value"),
    ],
)
def test_decode_ipv4_input_errors(ioc_registry, arguments, fragment):
    result = decode(ioc_registry(), **arguments)
    assert result["error"]["code"] == "invalid_input" and fragment in result["error"]["message"]


# ---------------------------------------------------------------------------
# defensive branches, reached with a stand-in harvest module
# ---------------------------------------------------------------------------

def with_stand_in(monkeypatch, **replacements):
    """Route the core's ``harvest`` module through a stand-in whose attributes can be replaced."""
    original = REAL_IMPORT_CORE  # not plugins.import_core, which an earlier stand-in may have replaced
    real = original(adapter.PLUGIN_ID, adapter.PACKAGE, "harvest")
    errors = original(adapter.PLUGIN_ID, adapter.PACKAGE, "errors")
    stand_in = SimpleNamespace(StringBlob=real.StringBlob, blob_from_bytes=real.blob_from_bytes, harvest=real.harvest,
                               HarvestResult=real.HarvestResult)
    for name, value in replacements.items():
        setattr(stand_in, name, value)

    def import_core(plugin_id, pkg, module=""):
        return stand_in if module == "harvest" else original(plugin_id, pkg, module)

    monkeypatch.setattr(plugins, "import_core", import_core)
    return real, errors


def test_core_cancellation_becomes_a_timeout(ioc_registry, monkeypatch):
    registry = ioc_registry()

    def harvest(blobs, options, *, should_cancel):
        while not should_cancel():
            time.sleep(0.01)
        return real.HarvestResult(cancelled=True)

    real, _ = with_stand_in(monkeypatch, harvest=harvest)
    result = registry.dispatch("ioc-harvester.find_iocs", {"text": "a"}, deadline=time.monotonic() + 0.2)
    assert result["error"]["code"] == "timeout"


def test_a_spontaneous_core_stop_returns_partial_results(ioc_registry, monkeypatch):
    registry = ioc_registry()
    real, _ = with_stand_in(monkeypatch, harvest=lambda blobs, options, **kw: real.HarvestResult(cancelled=True))
    result = registry.dispatch("ioc-harvester.find_iocs", {"text": "nothing"})
    assert result["ok"] is True and result["data"]["complete"] is False and result["meta"]["truncated"] is True
    assert any("stopped early" in warning for warning in result["warnings"])


def test_the_core_result_limit_marks_the_result_truncated(ioc_registry, monkeypatch):
    registry = ioc_registry()
    real, _ = with_stand_in(monkeypatch, harvest=lambda blobs, options, **kw: real.HarvestResult(truncated=True))
    for name, arguments in (("ioc-harvester.find_iocs", {"text": "x"}),
                            ("ioc-harvester.scan_strings", {"analysis": {"strings": [STRINGS[0]]}})):
        result = registry.dispatch(name, arguments)
        assert result["ok"] is True and result["data"]["complete"] is False, name
        assert result["meta"]["truncated"] is True
        assert any("result limit" in warning for warning in result["warnings"])


def test_core_parse_errors_are_translated(ioc_registry, monkeypatch, tmp_path):
    registry = ioc_registry()
    path = write(tmp_path, "s.exe", sample_pe())

    def fail(*args, **kwargs):
        raise errors.ParseError("refusing to decode")

    _, errors = with_stand_in(monkeypatch, blob_from_bytes=fail)
    scanned = scan(registry, path)
    assert scanned["error"]["code"] == "analysis_failed" and "could not be decoded" in scanned["error"]["message"]
    strings = scan_strings(registry, [STRINGS[0]])
    assert strings["error"]["code"] == "invalid_input"
    assert "$.analysis.strings[0] cannot be decoded as latin-1" in strings["error"]["message"]
    with_stand_in(monkeypatch, harvest=fail)
    scanned = scan(registry, path)
    assert scanned["error"]["code"] == "analysis_failed" and "IOC harvest of s.exe failed" in scanned["error"]["message"]
    text = registry.dispatch("ioc-harvester.find_iocs", {"text": "x"})
    assert text["error"]["code"] == "invalid_input" and "IOC harvest of the supplied text" in text["error"]["message"]


def test_settings_warnings_are_forwarded(ioc_registry, monkeypatch):
    registry = ioc_registry()
    original = REAL_IMPORT_CORE
    config = original(adapter.PLUGIN_ID, adapter.PACKAGE, "config")

    def options_from_values(**values):
        options, _ = config.options_from_values(**values)
        return options, ["iocHarvester.types: ignoring unknown type 'x'"]

    stand_in = SimpleNamespace(options_from_values=options_from_values)
    monkeypatch.setattr(plugins, "import_core",
                        lambda plugin_id, pkg, module="": stand_in if module == "config" else original(plugin_id, pkg, module))
    result = registry.dispatch("ioc-harvester.find_iocs", {"text": "8.8.8.8"})
    assert result["ok"] is True and "iocHarvester.types: ignoring unknown type 'x'" in result["warnings"]


# ---------------------------------------------------------------------------
# real system binaries (opt-in: BN_ORCH_REAL_BINARIES=1)
# ---------------------------------------------------------------------------

@requires_real_binaries
def test_scan_real_system_binaries(ioc_registry):
    binaries = system_binaries()
    if not binaries:
        pytest.skip("no system binaries found on this platform")
    registry = ioc_registry(allowed_roots=tuple(sorted({os.path.dirname(path) for path in binaries})))
    for path in binaries:
        with open(path, "rb") as handle:
            content = handle.read()
        result = scan(registry, path, limit=1000)
        assert result["ok"] is True, (path, result["error"])
        window = result["data"]["window"]
        assert window["file_offset"] == 0 and window["file_size"] == len(content)
        for item in result["data"]["iocs"]["items"]:
            assert 0 <= item["file_offset"] < len(content)
            assert item["type"] in adapter.IOC_TYPES and item["value"]


@requires_real_binaries
@pytest.mark.skipif(not os.path.isfile(r"C:\Windows\System32\notepad.exe"), reason="needs Windows notepad.exe")
def test_scan_notepad(ioc_registry):
    path = r"C:\Windows\System32\notepad.exe"
    result = scan(ioc_registry(allowed_roots=(os.path.dirname(path),)), path, limit=1000)
    assert result["ok"] is True, result["error"]
    assert result["meta"]["inputs"][0]["format"] == "pe"
    data = result["data"]
    assert data["window"]["end_of_file"] is True and data["complete"] is True
    urls = [item["value"] for item in by_type(result).get("url", [])]
    assert any("microsoft.com" in url for url in urls), urls
    with open(path, "rb") as handle:
        content = handle.read()
    for item in data["iocs"]["items"]:  # ASCII hits are at the bytes they name
        raw = item["raw"].encode("latin-1", "replace")
        if content[item["file_offset"]:item["file_offset"] + len(raw)] != raw:
            wide = item["raw"].encode("utf-16-le")
            assert content[item["file_offset"]:item["file_offset"] + len(wide)] == wide, item


@requires_real_binaries
@pytest.mark.parametrize("name", ["notepad.exe", "cmd.exe"])
def test_scan_real_binaries_match_the_plugin(ioc_registry, plugin_bn_adapter, name):
    """On real Windows binaries the tool reports exactly what the plugin's selection scan of the whole file does."""
    path = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", name)
    if not os.path.isfile(path):
        pytest.skip(f"needs Windows {name}")
    with open(path, "rb") as handle:
        content = handle.read()
    expected = plugin_bn_adapter.module.harvest_range(MemoryView(content), 0, len(content),
                                                      plugin_bn_adapter.default_options)
    items = scan_all(ioc_registry(allowed_roots=(os.path.dirname(path),)), path)
    assert as_tuples(items, "file_offset") == core_tuples(expected.iocs)
    assert any(item["type"] == "url" and "schemas.microsoft.com" in item["value"] for item in items), items
