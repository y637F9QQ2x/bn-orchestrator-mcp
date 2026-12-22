"""kernel-image-loader adapter tests (need a kernel-image-loader checkout: see conftest.PLUGIN_ROOTS).

The kernel images are bundled below as zlib-compressed, base64-encoded constants.  They are synthetic
(no real kernel, no third-party code) and were generated with the kernel-image-loader test builder
``tests/kernelfixtures.py`` of the plugin repository:

* ``ELF``: ``elf_kernel(Spec(functions=64, filler=False))[0]`` -- a 64-bit x86_64 vmlinux-style ELF with a
  base-relative, names-first kallsyms table of 129 entries, a linux_banner and two PT_LOAD segments.
* ``RAW_ARM64``: ``kernel_image(Spec(functions=40, filler=False, header="arm64")).data`` -- a raw arm64
  Image (no ELF), whose kallsyms table symbols point at the tables themselves.

Both link at 0xffffffc008000000, a kernel address beyond the range a JSON number holds exactly, so the
adapter emits every address as a 0x hex string.
"""

from __future__ import annotations

import base64
import json
import os
import time
import zlib
from types import SimpleNamespace

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import kernel_image_loader as adapter
from bn_orchestrator.adapters.base import RAW_BYTES, StrictValidator, ToolSpec
from bn_orchestrator.config import Config
from bn_orchestrator.manifest import validate_fragment
from bn_orchestrator.registry import Registry

ELF_SHA256 = "61a2500ed5080b608f58ef1982fe58cf125c86c992945c18c3296f5b44602170"
ELF = zlib.decompress(base64.b64decode("""
eNrtnQt8VNWdx//nnjNJGB/EJz6qjooFtcR5J7FoQwRUXsZkQlDRySSZkCHJTJi5CQn4iF211hah1lpXbJu11q0UC+Vt5RHlJQosUsujisZaFXwg
UnyByv7uvWcicbe7tt39fHbr//vJb/4z53fPvec1597Dhzv3lhFjRhpCUBaDLiX9Ka/78OHDJTq9qKt3EyqhImxXQnmUa2/rshLze207X29s0anZ
qLez8uVYbzp7/ez2TvTodG/ffAzDMAzDMAzDMAzD/PWUDCu9bPiIkZdfceWo0WPGjruq7Oryikjl+KoJ11x73cTrb4hWx2pq6+L1kxoSkxubmpOp
linpjNnaNrW9Y9r0G2+6+Zb/6+X/7/z8kiF72GefffbZZ5/9r5b/914/sM8+++yzzz777LPPPvvss88+++yzzz777LPPPvvss88+++yzzz777LPP
Pvvss88+++yzzz777LPPPvvss88+++yzzz777LPPPvvss88+++yzzz777LPP/t/ij0kkW9s9bfF0JpFKesIF4QLvkExH0myIm4laz+Ca1kRTXTxd
YseGVMY83zN4Um2txxco8Bd4z/ec6/NUjC3zlJWPGDG2LOLxe/1h9/+r3z/MPvlA6ZirY7YWx1Dfxw+coOPJOp6q49d0PEvHc3Q8T8fBOl6oY4GO
Ph2DOhbqeLGOl/Q+c8HhMh1H6niljmN0vErHch0rdZyg43U63qBjTMc6HSfpOFnHZur7+IaMjm06duh4o47ZH4T8to6363injt/T8W4df6DjvTr+
WMcHdPyJjl06/lzHR3R8VMe5Os7TcQH/tOeX4tbs+K9seKJOVmY2GJUb8iJ4/4KZ7pDueV53Jd6d8Jt2esk0PvFKc2A7VCfNpT4ZWeaX7kUBWQWZ
q4M5ObX1iejT4jPpXhOW5pqwyqkzXlWHM/JVI/KHo4bFajKpIaZsO+piWbW+SLqfLJYm9KnPq8wlPp90L35dRha/rqrW+QKuM2Yv8AWle/sbMrL9
DWUu94VVZJuvULrX7pZVa3crc4evWEV2+r3SvWKPNFfsUZGVfr+rasFj/oB0r3pTmqveVJFuf0iZ8/xh6V76lowsfUtVLfMXKXORv1i6V78tI6vf
Vub8gE9F1gRQlTnvyKo57yhzfSCoIk8GQtL91F5pPrVXRZYEClXV4gAKve5daa571xWZuyCIYm8PotjL98nI8n2qalswoMy1QZR6x3sysuM9Ze4M
otQrgij1yv2yauV+l7ngsSCKvSqEYnf/WZrQJyG/qloaQqGXHZDmsgMqsiiEQq8OodBPFxqf4cBrQijznBDKvP59GVn/vjKfDPvkp2EUeckHsmrJ
Bznlm1+i/rtkZXxDv3KVbM2tyU+erj5eXjzTlX55W/Gz6uO1xRtdB1s7B2XkwdhrORXNJx+TzuQeipqxmqa461B0Rrw9tyJVX7/VzLgr0kf/NtEm
a2Jb+1VsnTIgdX0y9prr8MJrJh3vqsw8am5wmQtXFc50RRZ2Fz6L9/MKN+YM37wwnqxTw6OZXa6653cWzVQfrSh6Vn20smije/zUJxqjqZrJr3jd
bdm3vtzSzTWZAS+Zcvjju9SHizd5XTW/X7fJ5/pw7oJNfln6Ql3v+DSjFItSKkrxKDUlKB1FSpTa7dBiv9Q7r0iKNVG8iRrjFK+ldIpiSapPUSJJ
HVFKx6jdpFiaMtZmLZYa7BfsPI7UDjJTyAwTR2hI4c+0ZKXEm0waiP2hJPUp7CTT0WylxZyPdnqd8znRiD+rnK3UbL9pjuPxNT7yUwDze4jCmN2L
qJha46iKXR/rTTPKYZUaCY1xFHUYlaICURqOCtip6VgbimXnMFMoHgqQsQ4SxY5qrJ2Y1q6aY1bNmhwTWVK2be2ovBFng/LGXjNCkSiNpyqqcTar
iVOtvePaBvzpI9WjGRJkvWRwjqihWpwh4lSP80MDJXB2aKQmnBuSlMKZYQqhBcmkVpwVplI7zgnTrHx2bRLOrhNNNLmVGhGaozRFF6zVqkOb3mJq
NkeHrvY0257c6lQQWa1BgCKmU2jWWHISmj+N3kWx0mnyelEN7CXWQrVWF8abaRL63t7E8ptQn2SKknZKC7bK2JtlbNO09tbqeG3IiaPgWNZxECal
nLyWgYwxnQnRyma1sp2xWW9jlyKRTOjRo4dYwhrDziFRYutTOtYR1QOwru9ocoaOGad2exvsq3eEZZvG3iTbMnbX9/ab06dOa2UTdU2iaDaT4rFs
+ztjRrd/by2y/aAHhz6kU3O7S3o7ShdA18s+ZLYz7Rbs/XrYTahbSzee07m9LZYdEU7j6C9enwYJoUXw5YunsQ+vj7x+8qHPMRXUpqgO1UpmKBOn
jEltVmGm2ds59c52l10Fp2udsjg9m6345713ZM8VotWSOAZ2j6PEcADMIdZHa0jCidfiTSbaN0um44spZsrauDmeIR8KHiJfEfkxLwTJX0gBLwUC
FAhToJiCfgqGKFhEIR+FghT2UjhApU5thts1K9cH//z7nDzivXOcSJ9xFenTM5EvtGoETegg8TyufnQ09afjcXV7Kp2JWe8bdBFmrxBmrW/iuWDD
MCddTqNoLJVRBeaPiZgV6jEbNGEOMPHNn46rvjtwpTeD7qH76EH6Ba7K5tEiWkorqJueojW0jp6mZ2gjbaYttJWep+30IvXQn2g3vUP76QB9QAfp
E5IiVxwrThCnijPE2WKQGCLCYqi4TIwUV4gKUSkmiGvFRFEr6kWTSIl2MV3cLDrFbeIOcae4S3xf3C1miXvEveI+cb94QDwofiq6xEPiYfGI+KWY
I+aKX4v5YoFYJJaIZaJbrBfPiE3iOfG8eFG8IvaI/eKgICPPONY43hhgnG6cZZxrDDIuMC4y/EahcbFxiVFqXG6MNsYZEWOCcYNRZySMFsM0phm3
Gt8xZhg/NGYbDxm/MhYbjxvrjGeM54wdxi7jTeMj45AhZK48SZ4jvXKoHC3HyatlRMbkFNkpZ8jZ8lG5RK6RW+QuuVcekm7VX52oBqjT1JnqbDVQ
DVYXqgLlU2E1VI1SlSqmMupWdbu6S81U96rZ6mfqYbVIrVMb1Rb1O7VN7VQvqpfVH9Vrard6S+1V76kD6kN1UH2qyCVdble+6xTXQFfQVeoqc1W7
vnhduC+7OILyoFMgD1QClUHVUCd0P9QFzYe6oZ4jhIfE2cqHPFAJVA21QJ1QF9QNbYF6DHsIkgfyQiVQNdQJzYK6oG6oB9onnQWbByqByqBqqBPq
guZD3VCPch5Olw95oBLIqmkL1Al1Qd3QFqjH5TyQzgN5oRKoGuqEZkFdUDfUA+3LcRaKHqgEKoOqoU6oC5oPdUM91mIyD8eHPFAJVA21QJ1QF9QN
bYF6IHytPtfVyArlQzhjUx50/3jkgfImQljA5VejX6r14gwqgaqhzhb9XD0oHzoF8lifb0M+iGZ9rjwof9YRC6ze5/fl2XWcTnQsYUaw2jGFyzG7
4S8ifP/pKMJ1DaYBa21caK8sBxDmCVw00OlE37LXwliunkuYNGgQ0Wh79XuVvYaO2StGlKnGPmSrXX5hj5aT7H4osFugn/38v3J7Oe6z2wFXhnHC
rINpCXOVtbwN2ot0NEuIMHdZC90w0TVEx9njqYjoWqITCZddmK+sZTtWsFMIVyzWEvt6NA5hBsNFjbXybbLXu0nC1Y21AMbafqi9Uj7NXoejpWvt
hf6lRGfYK/IzCXOi9aTCUqKzCbOjtewfQZg4rfU5lv5XEH3dXqNjuTyVcGlk/TvAKHvVPI3ofHvZfgFhQsVMS+OIbiK62V5DD3EGAcMwDMMwDMMw
DMPQV+L5efz/N9hn/3/P5xmQYRiGYRiGYb7aCGAACRRwgRyQC/JAP+AGR4GjwTHgWNAf5IPjwPHgBHAiOAmcDAaAU8Cp4DRwOvgaOAOcCc4CHnA2
OAecCwaC88DXwSAwGJwPLgAXgm+AIaAAXAS8wAf8IACCIATCoBAUgWJwMfgmGAouAZeCb4ESMAyUgsvAcDACjASXgyvAlWAUGA3GgLFgHLgKlIGr
QTmoABFQCcaDKjABXAOuBdeBieB6cAOIgmoQAzWgFtSBOKgHk0ADSIDJoBE0gWaQBCnQAqaANMgAE7SCNjAVtIMOMA1MBzeCm8DN4BbQCW4F3wb/
BG4Dt4M7wHfAneC74C7wPfB9MAPcDWaCWeAH4B7wQ3Av+BG4D/wY3A/+GTwAZoMHwU/AT8HPQBf4F/AQ+Dl4GPwCPAL+FfwSPArmgF+BueAx8Gsw
D8wHvwELwEKwCCwGS8BSsAw8Dn4LngDLwQqwEqwC3eBJ8BRYDdaAtWAdWA+eBhvAM+BZsBFsApvBv4Et4DmwFfwOPA9+D7aB7WAH2An+AF4AL4Jd
4CXwMugBr4A/glfBn8Br4HXwBtgN9oA3wVvgbfAO2AveBfvAe2A/+DM4AN4HH4APwUfgY3AQHAKfgE/BZ+Cw/f9+GIZhGIZhGIb5h6XAvq+qIJ2y
728qsG4300lOQk0mQwW1qebmeBJpmYaMmcZdo/8j990L55aLbIJz38Fx1PdGdk3eF/Ln6vxGNqFM56/Wnz3/df7+On/2fn/cf+Dk76S+N/z/hfyn
6fwym9Cp88/6cvk9Oq03/yydv+vL5T/viN8u6EP+f5r9P+QvOPLYR6KPX/QXfichy78DKV4hAA==
"""))
RAW_SHA256 = "db663fce2b3d71051e10370c8966f404d5c6650ab1ca1af0eccee3515445adfc"
RAW_ARM64 = zlib.decompress(base64.b64decode("""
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
AWfBOev/phqNRqPRaDQajeb/lb8D2NpWpQ==
"""))

BASE = "0xffffffc008000000"

ANALYZE = "kernel-image-loader.analyze"
SYMBOLS = "kernel-image-loader.list_symbols"
REPORT = "kernel-image-loader.report"
TOOLS = (ANALYZE, SYMBOLS, REPORT)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


@pytest.fixture
def kil(plugin_registry):
    """A registry that holds the kernel-image-loader tools (skips without the checkout, fails on CI)."""
    return plugin_registry("kernel-image-loader")


def write(tmp_path, name: str, data: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


@pytest.fixture
def elf_path(tmp_path) -> str:
    import hashlib

    assert hashlib.sha256(ELF).hexdigest() == ELF_SHA256
    return write(tmp_path, "vmlinux", ELF)


@pytest.fixture
def raw_path(tmp_path) -> str:
    import hashlib

    assert hashlib.sha256(RAW_ARM64).hexdigest() == RAW_SHA256
    return write(tmp_path, "Image", RAW_ARM64)


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def code(result) -> str:
    assert result["ok"] is False and result["data"] is None
    return result["error"]["code"]


def stand_in_pipeline(monkeypatch, analyze_impl):
    """Replace core.pipeline.analyze (report and errors stay real) to reach the adapter's error branches."""
    real_import = plugins.import_core
    pipeline = real_import("kernel-image-loader", "kernel_image_loader", "pipeline")
    errors = real_import("kernel-image-loader", "kernel_image_loader", "errors")

    def fake(plugin_id, pkg, module=""):
        if module == "pipeline":
            return SimpleNamespace(AnalyzeOptions=pipeline.AnalyzeOptions, analyze=analyze_impl)
        return real_import(plugin_id, pkg, module)

    monkeypatch.setattr(plugins, "import_core", fake)
    return errors


# ---------------------------------------------------------------------------
# the specs and the manifest
# ---------------------------------------------------------------------------


def test_tool_specs_are_valid_and_documented():
    names = [spec.name for spec in adapter.TOOLS]
    assert names == list(TOOLS)
    for spec in adapter.TOOLS:
        assert isinstance(spec, ToolSpec) and spec.plugin == "kernel-image-loader" and len(spec.name) <= 40
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) >= set(spec.data_schema.get("properties", {}))
        assert spec.input_schema["additionalProperties"] is False and "path" in spec.input_schema["required"]
        for argument in spec.input_schema["properties"].values():
            assert argument["description"].strip()
        assert spec.requirement == RAW_BYTES and spec.bn_sources == ()
    assert adapter.PLUGIN_ID == "kernel-image-loader"
    assert adapter.PACKAGE == plugins.KNOWN_PLUGINS["kernel-image-loader"]


def test_manifest_fragment_lists_exactly_the_tools():
    path = os.path.join(os.path.dirname(adapter.__file__), "..", "manifest", "kernel-image-loader.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    fragment = validate_fragment(json.loads(raw.decode("utf-8")), "kernel-image-loader.json")
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in adapter.TOOLS}
    assert fragment["source"] == {"repo": "y637F9QQ2x/kernel-image-loader", "ref": "1.0.2"}


def test_missing_plugin_still_lists_the_tools(tmp_path):
    plugins.configure(())
    registry = Registry(adapter.TOOLS, Config(allowed_roots=(str(tmp_path),), include_timing=False))
    path = write(tmp_path, "vmlinux", ELF)
    for name in TOOLS:
        assert registry.get(name) is not None
        assert code(registry.dispatch(name, {"path": path})) == "plugin_unavailable", name


# ---------------------------------------------------------------------------
# analyze
# ---------------------------------------------------------------------------


def test_analyze_an_elf_kernel(kil, elf_path):
    result = kil.dispatch(ANALYZE, {"path": elf_path})
    data = ok(result)
    assert data["found"] is True and data["source_size"] == len(ELF) and data["sha256"] == ELF_SHA256
    assert result["meta"]["inputs"][0]["sha256"] == ELF_SHA256 and result["meta"]["bytes_read"] == len(ELF)
    assert data["layers"][0]["kind"] == "input" and data["layers"][0]["size"] == len(ELF)
    payload = data["payload"]
    assert payload["container"] == "elf" and payload["arch"]["machine"] == "x86_64"
    assert payload["elf"]["bits"] == 64 and payload["elf"]["machine_name"] == "x86_64"
    assert payload["elf"]["segments"] >= 2 and payload["elf"]["entry"].startswith("0x")
    layout = data["kallsyms"]["layout"]
    assert layout["count"] == 129 and layout["address_mode"] == "relative" and layout["order"] == "names-first"
    assert layout["pointer_size"] == 8 and layout["big_endian"] is False
    assert layout["relative_base"] == BASE and data["kallsyms"]["invalid_names"] == 0
    plan = data["plan"]
    assert plan["platform"] == "linux-x86_64" and plan["base_source"] == "elf" and plan["image_base"] == BASE
    assert plan["pointer_size"] == 8 and plan["big_endian"] is False
    assert plan["counts"] == {"symbols": 90, "functions": 68, "data": 22, "aliases": 12, "regions": 2,
                              "kallsyms": 129}
    assert len(plan["regions"]) == 2 and all(r["start"].startswith("0x") for r in plan["regions"])
    assert {r["semantics"] for r in plan["regions"]} <= set(adapter.SEMANTICS)
    assert len(plan["sections"]) == 5 and plan["banner"]["version"] == "6.6.0-synthetic"
    assert {entry["label"] for entry in plan["skipped"]} and all(e["count"] >= 0 for e in plan["skipped"])


def test_analyze_a_raw_arm64_image(kil, raw_path):
    data = ok(kil.dispatch(ANALYZE, {"path": raw_path}))
    assert data["found"] is True and data["payload"]["container"] == "arm64-image"
    assert data["payload"]["elf"] is None  # exercises the elf: null branch of the schema
    assert data["plan"]["platform"] == "linux-aarch64" and data["plan"]["machine"] == "aarch64"
    assert data["plan"]["base_source"] == "table-symbol" and data["plan"]["image_base"] == BASE
    assert data["kallsyms"]["layout"]["address_mode"] in adapter.ADDRESS_MODES


def test_analyze_a_non_kernel_is_an_honest_negative(kil, tmp_path):
    path = write(tmp_path, "blob.bin", b"\x00" * 2048 + b"not a kernel")
    result = kil.dispatch(ANALYZE, {"path": path})
    data = ok(result)
    assert data["found"] is False and data["payload"] is None and data["kallsyms"] is None and data["plan"] is None
    assert any("no kallsyms table" in warning for warning in result["warnings"])


def test_analyze_platform_override(kil, raw_path):
    data = ok(kil.dispatch(ANALYZE, {"path": raw_path, "platform_override": "linux-armv7"}))
    assert data["plan"]["platform"] == "linux-armv7" and data["plan"]["platform_source"] == "setting"


# ---------------------------------------------------------------------------
# list_symbols
# ---------------------------------------------------------------------------


def test_list_symbols_of_an_elf_kernel(kil, elf_path):
    result = kil.dispatch(SYMBOLS, {"path": elf_path, "limit": 1})
    data = ok(result)
    assert data["found"] is True and data["image_base"] == BASE and data["platform"] == "linux-x86_64"
    assert data["kallsyms"] == {"count": 129, "address_mode": "relative"}
    page = data["symbols"]
    assert page["total"] == 90 and page["returned"] == 1 and page["next_offset"] == 1
    first = page["items"][0]
    assert first == {"address": BASE, "name": "head_entry", "type": "T", "kind": "function", "thumb": False,
                     "aliases": ["_head", "_stext", "_text"]}
    assert result["meta"]["truncated"] is True


def test_list_symbols_filters(kil, elf_path):
    data = ok(kil.dispatch(SYMBOLS, {"path": elf_path, "kind": "data", "limit": 2000}))
    assert data["symbols"]["total"] == 22 and all(s["kind"] == "data" for s in data["symbols"]["items"])
    named = ok(kil.dispatch(SYMBOLS, {"path": elf_path, "name_contains": "alpha", "limit": 2000}))
    assert named["symbols"]["total"] >= 1 and all("alpha" in s["name"] for s in named["symbols"]["items"])
    typed = ok(kil.dispatch(SYMBOLS, {"path": elf_path, "type": "T", "limit": 2000}))
    assert typed["symbols"]["total"] >= 1 and all(s["type"] == "T" for s in typed["symbols"]["items"])


def test_list_symbols_of_a_non_kernel_is_empty(kil, tmp_path):
    path = write(tmp_path, "blob.bin", b"\x00" * 2048)
    data = ok(kil.dispatch(SYMBOLS, {"path": path}))
    assert data["found"] is False and data["image_base"] is None and data["platform"] is None
    assert data["kallsyms"] is None and data["symbols"]["total"] == 0


# ---------------------------------------------------------------------------
# report
# ---------------------------------------------------------------------------


def test_report_markdown_and_text(kil, elf_path):
    markdown = ok(kil.dispatch(REPORT, {"path": elf_path}))
    assert markdown["format"] == "markdown" and markdown["report"].startswith("# vmlinux")
    # Markdown escapes the underscore, so the platform reads "linux-x86\_64"; "linux-x86" survives.
    assert "kallsyms" in markdown["report"] and "linux-x86" in markdown["report"]
    assert "6.6.0-synthetic" in markdown["report"]
    assert markdown["truncated"] is True  # 90 symbols, more than the report lists
    text = ok(kil.dispatch(REPORT, {"path": elf_path, "format": "text"}))
    assert text["format"] == "text" and text["report"].startswith("vmlinux\n===")
    assert "linux-x86_64" in text["report"]  # plain text does not escape


# ---------------------------------------------------------------------------
# bad arguments and defensive branches
# ---------------------------------------------------------------------------


def test_bad_arguments_are_rejected_by_the_schema(kil, elf_path):
    assert code(kil.dispatch(SYMBOLS, {"path": elf_path, "kind": "Function"})) == "invalid_input"
    assert code(kil.dispatch(SYMBOLS, {"path": elf_path, "limit": 0})) == "invalid_input"
    assert code(kil.dispatch(REPORT, {"path": elf_path, "format": "html"})) == "invalid_input"
    assert code(kil.dispatch(ANALYZE, {"path": elf_path, "platform_override": "bad platform"})) == "invalid_input"


def test_core_cancellation_becomes_a_timeout(kil, elf_path, monkeypatch):
    def analyze_impl(data, *, options, decoders, should_cancel):
        while not should_cancel():
            time.sleep(0.01)
        raise errors.AnalysisCancelled("analysis cancelled")

    errors = stand_in_pipeline(monkeypatch, analyze_impl)
    result = kil.dispatch(ANALYZE, {"path": elf_path}, deadline=time.monotonic() + 0.3)
    assert code(result) == "timeout"


def test_a_core_defect_becomes_analysis_failed(kil, elf_path, monkeypatch):
    def analyze_impl(data, *, options, decoders, should_cancel):
        raise IndexError("index out of range")

    stand_in_pipeline(monkeypatch, analyze_impl)
    result = kil.dispatch(ANALYZE, {"path": elf_path})
    assert code(result) == "analysis_failed" and "core failed on it" in result["error"]["message"]
