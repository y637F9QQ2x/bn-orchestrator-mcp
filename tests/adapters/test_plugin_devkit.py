"""plugin-devkit adapter tests (need a plugin-devkit checkout: BN_EXTENSIONS_PATH or the suite around this repo).

Author Devkit lints a plugin's own text files, so every input is synthetic and built here: plugin.json,
LICENSE, README.md and requirements.txt texts, written to the test's temporary directory when a tool reads
files.  The raw_bytes tool is checked against the plugin's own folder lint (``core.repo.lint_folder``) on the
same files, so the adapter cannot drift from what the plugin reports.  The test that feeds real system
binaries is gated behind BN_ORCH_REAL_BINARIES and carries no coverage.
"""

from __future__ import annotations

import json
import os
import time

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import plugin_devkit as adapter
from bn_orchestrator.adapters.base import NONE, RAW_BYTES, StrictValidator, ToolSpec
from bn_orchestrator.builtin import builtin_tools
from bn_orchestrator.config import Config
from bn_orchestrator.registry import Registry
from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REPO_ROOT, REQUIRE_PLUGINS, TINY_PE
from realbin import requires_real_binaries, system_binaries

FILE = "plugin-devkit.lint_manifest_file"
TEXT = "plugin-devkit.lint_manifest"
README_TOOL = "plugin-devkit.lint_readme"
REQUIREMENTS_TOOL = "plugin-devkit.lint_requirements"
LICENSE_TOOL = "plugin-devkit.identify_license"
VERSION_TOOL = "plugin-devkit.verify_version"
RULES_TOOL = "plugin-devkit.list_rules"
EXPECTED_TOOLS = {
    FILE: RAW_BYTES,
    TEXT: NONE,
    README_TOOL: NONE,
    REQUIREMENTS_TOOL: NONE,
    LICENSE_TOOL: NONE,
    VERSION_TOOL: NONE,
    RULES_TOOL: NONE,
}

MIT = (
    "MIT License\n\nCopyright (c) 2026 Kazuma Matsumoto\n\n"
    "Permission is hereby granted, free of charge, to any person obtaining a copy\n"
    "of this software and associated documentation files (the \"Software\"), to deal\n"
    "in the Software without restriction.\n"
)
GPL3_HEADER = "GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007\n"
README = "# Sample Tool\n\nFinds things.\n\n## Usage\n\nRun **Sample Tool**.\n\n## License\n\nMIT\n"


def manifest(**changes) -> dict:
    data = {
        "pluginmetadataversion": 2,
        "name": "Sample Tool",
        "type": ["helper"],
        "api": ["python3"],
        "description": "Finds things",
        "longdescription": "",
        "license": {"name": "MIT", "text": MIT},
        "platforms": ["Darwin", "Linux", "Windows"],
        "version": "1.0.0",
        "author": "Kazuma Matsumoto",
        "minimumbinaryninjaversion": 10601,
    }
    for key, value in changes.items():
        if value is KeyError:
            data.pop(key)
        else:
            data[key] = value
    return data


def manifest_text(**changes) -> str:
    return json.dumps(manifest(**changes), indent=2) + "\n"


@pytest.fixture
def plugin_registry(tmp_path):
    """The conftest factory over the built-in tools and this adapter's tools only (adapter contract section 15).

    The registry and dispatch path are the server's; only the catalogue is fixed, so these tests do not depend on
    which other adapters exist.  A missing checkout skips -- or fails on CI (BN_ORCH_REQUIRE_PLUGINS).
    """

    def build(**overrides) -> Registry:
        manager = plugins.PluginManager(PLUGIN_ROOTS)
        if manager.package_dir(adapter.PLUGIN_ID) is None:
            message = "plugin checkout not found: plugin-devkit (set BN_EXTENSIONS_PATH)"
            if REQUIRE_PLUGINS:
                pytest.fail(message)
            pytest.skip(message)
        settings = dict(extension_paths=PLUGIN_ROOTS, allowed_roots=(FIXTURES_DIR, str(tmp_path)), include_timing=False)
        settings.update(overrides)
        config = Config(**settings)
        plugins.configure(config.extension_paths)
        return Registry(list(builtin_tools()) + list(adapter.TOOLS), config)

    return build


@pytest.fixture
def devkit(plugin_registry):
    return plugin_registry()


@pytest.fixture
def registry(config):
    """No plugin roots: every plugin-devkit call must answer plugin_unavailable."""
    return Registry(list(builtin_tools()) + list(adapter.TOOLS), config)


def write(tmp_path, name, content) -> str:
    path = tmp_path / name
    if isinstance(content, str):
        content = content.encode("utf-8")
    path.write_bytes(content)
    return str(path)


def codes(result) -> list:
    return [item["code"] for item in result["data"]["issues"]["items"]]


def ok(result) -> dict:
    assert result["ok"] is True, result["error"]
    return result["data"]


# ---------------------------------------------------------------------------
# tool specifications and the manifest fragment
# ---------------------------------------------------------------------------


def test_tool_specs_are_valid_and_match_the_manifest_fragment():
    assert adapter.PLUGIN_ID == "plugin-devkit" and adapter.PACKAGE == plugins.KNOWN_PLUGINS["plugin-devkit"]
    assert {spec.name: spec.requirement for spec in adapter.TOOLS} == EXPECTED_TOOLS
    for spec in adapter.TOOLS:
        assert isinstance(spec, ToolSpec)
        assert spec.bn_sources == ()
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) == set(spec.data_schema["properties"]), spec.name
        assert len(spec.name) <= 40 and spec.title[0].isupper()
    path = os.path.join(REPO_ROOT, "bn_orchestrator", "manifest", "plugin-devkit.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    fragment = json.loads(raw.decode("utf-8"))
    assert fragment["plugin_id"] == "plugin-devkit" and fragment["package"] == "plugin_devkit"
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in adapter.TOOLS}


def test_missing_plugin_still_lists_the_tools(registry, tmp_path):
    for name in EXPECTED_TOOLS:
        assert registry.get(name) is not None
    result = registry.dispatch(TEXT, {"manifest_text": "{}"})
    assert result["error"]["code"] == "plugin_unavailable"
    result = registry.dispatch(FILE, {"path": write(tmp_path, "plugin.json", "{}")})
    assert result["error"]["code"] == "plugin_unavailable"
    assert result["meta"]["bytes_read"] == 2


# ---------------------------------------------------------------------------
# lint_manifest (texts) and lint_manifest_file (files)
# ---------------------------------------------------------------------------


def test_clean_plugin_passes(devkit):
    data = ok(devkit.dispatch(TEXT, {"manifest_text": manifest_text(), "license_text": MIT, "readme_text": README,
                                     "running_build": 10601}))
    assert data["verdict"] == "pass" and data["counts"] == {"error": 0, "warning": 0, "info": 0}
    assert data["summary"] == "0 errors, 0 warnings, 0 info" and data["issues"]["total"] == 0
    assert data["manifest"] == {
        "parsed": True, "is_object": True, "legacy_nesting": False, "byte_order_mark": False, "duplicate_keys": [],
        "name": "Sample Tool", "version": "1.0.0", "author": "Kazuma Matsumoto", "license_name": "MIT",
        "minimum_build": 10601, "maximum_build": None, "displayed_text": "readme",
    }
    assert data["files"] == {"license": True, "readme": True, "requirements": False}
    assert data["running_build"] == 10601


def test_clean_plugin_files_pass(devkit, tmp_path):
    result = devkit.dispatch(FILE, {
        "path": write(tmp_path, "plugin.json", manifest_text()),
        "license_path": write(tmp_path, "LICENSE", MIT),
        "readme_path": write(tmp_path, "README.md", README),
        "requirements_path": write(tmp_path, "requirements.txt", "pefile>=2023.2.7\n"),
    })
    data = ok(result)
    assert data["verdict"] == "pass" and data["files"] == {"license": True, "readme": True, "requirements": True}
    assert [item["name"] for item in result["meta"]["inputs"]] == ["plugin.json", "LICENSE", "README.md",
                                                                   "requirements.txt"]


def test_missing_companion_texts_are_reported_like_missing_files(devkit):
    data = ok(devkit.dispatch(TEXT, {"manifest_text": manifest_text()}))
    assert data["verdict"] == "fail"
    assert codes({"data": data}) == ["license-file-missing", "readme-missing"]
    assert data["files"] == {"license": False, "readme": False, "requirements": False}


FLAWED_MANIFEST = (
    '\ufeff{\n'
    '  "pluginmetadataversion": 2,\n'
    '  "name": "Binja Helper Plugin",\n'
    '  "type": ["helper", "Helper"],\n'
    '  "api": ["python3"],\n'
    '  "description": "Finds things",\n'
    '  "longdescription": "",\n'
    '  "license": {"name": "GPL v3", "text": "something else"},\n'
    '  "platforms": ["windows"],\n'
    '  "version": "v1.0",\n'
    '  "version": "v1.0",\n'
    '  "author": "Kazuma Matsumoto",\n'
    '  "dependencies": {"pip": ["capstone"]},\n'
    '  "minimumbinaryninjaversion": 20000\n'
    '}\n'
)
FLAWED_README = "# Binary Ninja Helper\n\n![shot](docs/shot.png)\n\n[docs](docs/index.md)\n"
FLAWED_REQUIREMENTS = "\ufeffbinaryninja\npefile>=2023.2.7\n-e git+https://example.com/x.git\n"


def test_file_lint_reports_exactly_what_the_plugin_folder_lint_reports(devkit, tmp_path):
    """The raw_bytes tool equals core.repo.lint_folder on the same four files (ordered as the plugin's report)."""
    folder = tmp_path / "plugin"
    folder.mkdir()
    paths = {
        "path": write(folder, "plugin.json", FLAWED_MANIFEST),
        "license_path": write(folder, "LICENSE", MIT),
        "readme_path": write(folder, "README.md", FLAWED_README),
        "requirements_path": write(folder, "requirements.txt", FLAWED_REQUIREMENTS),
    }
    result = devkit.dispatch(FILE, dict(paths, running_build=10601, limit=1000))
    data = ok(result)
    repo = plugins.import_core("plugin-devkit", "plugin_devkit", "repo")
    report = plugins.import_core("plugin-devkit", "plugin_devkit", "report")
    expected = [
        {"severity": issue.severity, "code": issue.code or None, "field": issue.field, "line": issue.line,
         "message": issue.message}
        for issue in report.ordered(repo.lint_folder(str(folder), running_build=10601))
    ]
    assert data["issues"]["items"] == expected
    found = set(codes(result))
    assert {"manifest-bom", "manifest-duplicate-key", "name-forbidden-word", "license-mismatch",
            "license-name-mismatch", "version-format", "minimum-version-newer", "requirements-binaryninja",
            "requirements-unsupported-option", "requirements-encoding", "dependencies-pip-mismatch",
            "image-relative", "link-relative"} <= found
    assert data["verdict"] == "fail"
    assert data["manifest"]["byte_order_mark"] is True and data["manifest"]["duplicate_keys"] == ["version"]
    assert data["manifest"]["minimum_build"] == 20000 and data["manifest"]["name"] == "Binja Helper Plugin"
    lines = {item["code"]: item["line"] for item in data["issues"]["items"]}
    assert lines["version-format"] == 10  # attached from plugin.json like the plugin does


def test_text_lint_reports_the_same_as_the_file_lint(devkit, tmp_path):
    from_files = ok(devkit.dispatch(FILE, {
        "path": write(tmp_path, "plugin.json", FLAWED_MANIFEST),
        "readme_path": write(tmp_path, "README.md", FLAWED_README),
        "limit": 1000,
    }))
    from_text = ok(devkit.dispatch(TEXT, {"manifest_text": FLAWED_MANIFEST, "readme_text": FLAWED_README,
                                          "limit": 1000}))
    assert from_text == from_files


def test_findings_are_paginated(devkit):
    first = devkit.dispatch(TEXT, {"manifest_text": FLAWED_MANIFEST, "limit": 2})
    page = ok(first)["issues"]
    assert page["returned"] == 2 and page["next_offset"] == 2 and page["total"] > 2
    assert first["meta"]["truncated"] is True
    second = ok(devkit.dispatch(TEXT, {"manifest_text": FLAWED_MANIFEST, "offset": 2, "limit": 2}))["issues"]
    assert second["offset"] == 2 and second["items"] != page["items"]


def test_warnings_as_errors_changes_only_the_verdict(devkit):
    text = manifest_text(name="Sample Tool ")  # name-whitespace is a warning
    relaxed = ok(devkit.dispatch(TEXT, {"manifest_text": text, "license_text": MIT, "readme_text": README}))
    strict = ok(devkit.dispatch(TEXT, {"manifest_text": text, "license_text": MIT, "readme_text": README,
                                       "warnings_as_errors": True}))
    assert relaxed["verdict"] == "pass" and strict["verdict"] == "fail" and strict["warnings_as_errors"] is True
    assert relaxed["issues"] == strict["issues"] and codes({"data": strict}) == ["name-whitespace"]


def test_truncated_manifest_is_a_json_finding_with_its_line(devkit, tmp_path):
    full = manifest_text()
    truncated = full[: len(full) // 2]
    data = ok(devkit.dispatch(FILE, {"path": write(tmp_path, "plugin.json", truncated)}))
    assert data["verdict"] == "fail" and codes({"data": data}) == ["manifest-invalid-json"]
    issue = data["issues"]["items"][0]
    assert issue["line"] is not None and issue["message"].startswith("plugin.json is not valid JSON")
    assert data["manifest"]["parsed"] is False and data["manifest"]["displayed_text"] is None


def test_trailing_comma_gets_a_hint(devkit):
    data = ok(devkit.dispatch(TEXT, {"manifest_text": '{\n  "name": "x",\n  "api": ["python3",],\n}'}))
    assert "line 3 has a trailing comma" in data["issues"]["items"][0]["message"]


def test_empty_manifest(devkit, tmp_path):
    for result in (devkit.dispatch(FILE, {"path": write(tmp_path, "plugin.json", b"")}),
                   devkit.dispatch(TEXT, {"manifest_text": ""})):
        data = ok(result)
        assert codes(result) == ["manifest-invalid-json"] and data["manifest"]["parsed"] is False


def test_json_that_is_not_an_object(devkit):
    for text in ("null", "[1, 2]", "42"):
        result = devkit.dispatch(TEXT, {"manifest_text": text})
        data = ok(result)
        assert codes(result) == ["manifest-not-object"], text
        assert data["manifest"]["parsed"] is True and data["manifest"]["is_object"] is False


def test_legacy_nesting_facts_come_from_the_nested_object(devkit):
    nested = json.dumps({"plugin": manifest(longdescription="x" * 120)})
    data = ok(devkit.dispatch(TEXT, {"manifest_text": nested, "license_text": MIT}))
    assert "legacy-plugin-nesting" in codes({"data": data})
    facts = data["manifest"]
    assert facts["legacy_nesting"] is True and facts["name"] == "Sample Tool" and facts["displayed_text"] == "longdescription"


def test_deprecated_build_key_and_unsafe_values(devkit):
    text = manifest_text(minimumbinaryninjaversion=KeyError, minimumBinaryNinjaVersion=10601,
                         maximumbinaryninjaversion=2 ** 60, version=7, license="MIT")
    facts = ok(devkit.dispatch(TEXT, {"manifest_text": text}))["manifest"]
    assert facts["minimum_build"] == 10601 and facts["maximum_build"] is None  # 2**60 is not JSON-safe
    assert facts["version"] is None and facts["license_name"] is None


def test_long_manifest_values_are_clipped_in_the_facts(devkit):
    facts = ok(devkit.dispatch(TEXT, {"manifest_text": manifest_text(author="A" * 600)}))["manifest"]
    assert facts["author"] == "A" * adapter.MAX_FACT_CHARS


def test_lone_surrogates_are_made_json_safe(devkit):
    result = devkit.dispatch(TEXT, {"manifest_text": '{"name": "bad\\ud800name"}'})
    data = ok(result)
    assert data["manifest"]["name"] == "bad?name"
    assert "invalid-unicode" in codes(result)
    json.dumps(result, ensure_ascii=False).encode("utf-8")


def test_core_finding_cap_marks_the_result_truncated(devkit):
    text = manifest_text(type=[f"t{index}" for index in range(256)], platforms=[f"p{index}" for index in range(256)])
    result = devkit.dispatch(TEXT, {"manifest_text": text, "license_text": MIT, "readme_text": README, "limit": 1000})
    data = ok(result)
    assert data["issues"]["total"] == 501 and "issues-truncated" in codes(result)
    assert result["meta"]["truncated"] is True
    assert any("at most 500 findings" in warning for warning in result["warnings"])


def test_executables_are_refused_in_every_role(devkit, tmp_path):
    good = write(tmp_path, "plugin.json", manifest_text())
    elf = write(tmp_path, "tool.elf", b"\x7fELF\x02\x01\x01" + bytes(57))
    for arguments, role in (
        ({"path": TINY_PE}, "plugin.json"),
        ({"path": elf}, "plugin.json"),
        ({"path": good, "license_path": TINY_PE}, "LICENSE"),
        ({"path": good, "readme_path": elf}, "README.md"),
        ({"path": good, "requirements_path": TINY_PE}, "requirements.txt"),
    ):
        error = devkit.dispatch(FILE, arguments)["error"]
        assert error["code"] == "unsupported_binary", arguments
        assert error["details"]["role"] == role and f"not the plugin's {role}" in error["message"]


def test_garbage_bytes_are_findings_not_crashes(devkit, tmp_path):
    garbage = bytes(range(256)) * 4
    result = devkit.dispatch(FILE, {"path": write(tmp_path, "plugin.json", garbage)})
    assert ok(result)["verdict"] == "fail" and codes(result) == ["manifest-invalid-json"]
    assert "not valid UTF-8" in result["data"]["issues"]["items"][0]["message"]
    utf16 = ok(devkit.dispatch(FILE, {"path": write(tmp_path, "p16.json", manifest_text().encode("utf-16"))}))
    assert "UTF-16" in utf16["issues"]["items"][0]["message"]


def test_companion_encodings_are_reported(devkit, tmp_path):
    result = devkit.dispatch(FILE, {
        "path": write(tmp_path, "plugin.json", manifest_text()),
        "license_path": write(tmp_path, "LICENSE", MIT.encode("utf-16")),
        "readme_path": write(tmp_path, "README.md", README.encode("utf-8") + b"\xff\xfe broken"),
    })
    items = ok(result)["issues"]["items"]
    messages = {item["field"]: item["message"] for item in items if item["code"] == "file-encoding"}
    assert messages["LICENSE"] == "LICENSE is UTF-16 encoded; save it as UTF-8"
    assert messages["README.md"].startswith("README.md is not valid UTF-8 (first bad byte at offset")


def test_oversized_files_are_findings(devkit, tmp_path):
    huge_manifest = write(tmp_path, "plugin.json", b" " * (adapter.MAX_MANIFEST_BYTES + 1))
    result = devkit.dispatch(FILE, {"path": huge_manifest})
    assert codes(result) == ["file-too-large"] and result["data"]["manifest"]["parsed"] is False
    result = devkit.dispatch(FILE, {"path": write(tmp_path, "ok.json", manifest_text()),
                                    "license_path": write(tmp_path, "LICENSE", b"x" * (adapter.MAX_LICENSE_BYTES + 1))})
    found = codes(result)
    assert "file-too-large" in found and "license-file-missing" in found
    assert result["data"]["files"]["license"] is False


def test_hostile_files_in_every_role_give_well_formed_envelopes(devkit, tmp_path):
    """Directories, empty, truncated, random and wrong-format files: a finding or a typed error, never internal_error."""
    import random

    folder = tmp_path / "folder"
    folder.mkdir()
    hostile = {
        "directory": str(folder),
        "missing": str(tmp_path / "absent"),
        "empty": write(tmp_path, "empty", b""),
        "truncated": write(tmp_path, "truncated", manifest_text()[:37]),
        "random": write(tmp_path, "random", bytes(random.Random(5).randrange(256) for _ in range(4096))),
        "zip": write(tmp_path, "a.zip", b"PK\x03\x04" + bytes(60)),
        "png": write(tmp_path, "a.png", b"\x89PNG\r\n\x1a\n" + bytes(60)),
        "mz_stub": write(tmp_path, "stub", b"MZ" + bytes(10)),
        "deep": write(tmp_path, "deep.json", b"[" * 5000),
        "utf32": write(tmp_path, "u32", manifest_text().encode("utf-32")),
    }
    good = write(tmp_path, "plugin.json", manifest_text())
    expected_errors = {"directory": "invalid_path", "missing": "file_not_found"}
    for label, path in hostile.items():
        for role in ("path", "license_path", "readme_path", "requirements_path"):
            arguments = {"path": good, role: path}
            result = devkit.dispatch(FILE, arguments)
            assert set(result) == {"ok", "tool", "requirement", "data", "warnings", "error", "meta"}, (label, role)
            json.dumps(result, ensure_ascii=False).encode("utf-8")
            if label in expected_errors:
                assert result["error"]["code"] == expected_errors[label], (label, role)
            else:
                assert result["ok"] is True, (label, role, result["error"])
    data = ok(devkit.dispatch(FILE, {"path": hostile["deep"]}))
    assert codes({"data": data}) == ["manifest-invalid-json"] and "deeper than 64" in data["issues"]["items"][0]["message"]


def test_hostile_texts_give_well_formed_envelopes(devkit):
    hostile = ["[" * 200000, '{"a": ' + "9" * 5000 + "}", "[NaN]", "[1e999]", "\x00" * 100, '{"plugin": null}',
               '{"plugin": []}', '"' * 100000, "\ufeff\ufeff{}"]
    for text in hostile:
        for arguments in ({"manifest_text": text},
                          {"manifest_text": "{}", "license_text": text, "readme_text": text, "requirements_text": text}):
            assert devkit.dispatch(TEXT, arguments)["ok"] is True, text[:20]
        assert devkit.dispatch(README_TOOL, {"readme_text": text})["ok"] is True
        assert devkit.dispatch(REQUIREMENTS_TOOL, {"requirements_text": text, "dependencies_pip": [text[:100]]})["ok"]
        assert devkit.dispatch(LICENSE_TOOL, {"license_name": text[:200] or "x", "license_text": text})["ok"] is True
        assert devkit.dispatch(VERSION_TOOL, {"version": text[:1000], "core_version": text[:200]})["ok"] is True
    for tool, arguments in ((TEXT, {"manifest_text": "{}", "extra": 1}), (README_TOOL, {"readme_text": None}),
                            (REQUIREMENTS_TOOL, {"requirements_text": "a", "dependencies_pip": "a"}),
                            (LICENSE_TOOL, {"license_name": "x" * 257}), (VERSION_TOOL, {}), (RULES_TOOL, {"limit": 0})):
        assert devkit.dispatch(tool, arguments)["error"]["code"] == "invalid_input", tool


def test_argument_errors(devkit, tmp_path):
    assert devkit.dispatch(TEXT, {})["error"]["code"] == "invalid_input"
    assert devkit.dispatch(TEXT, {"manifest_text": 5})["error"]["code"] == "invalid_input"
    assert devkit.dispatch(TEXT, {"manifest_text": "{}", "running_build": 0})["error"]["code"] == "invalid_input"
    assert devkit.dispatch(TEXT, {"manifest_text": "{}", "limit": 0})["error"]["code"] == "invalid_input"
    missing = devkit.dispatch(FILE, {"path": str(tmp_path / "absent.json")})
    assert missing["error"]["code"] == "file_not_found"
    good = write(tmp_path, "plugin.json", "{}")
    assert devkit.dispatch(FILE, {"path": good, "readme_path": str(tmp_path / "nope.md")})["error"]["code"] == \
        "file_not_found"
    outside = devkit.dispatch(FILE, {"path": os.path.abspath(os.path.join(REPO_ROOT, "pyproject.toml"))})
    assert outside["error"]["code"] in ("access_denied", "invalid_path")


# ---------------------------------------------------------------------------
# lint_readme
# ---------------------------------------------------------------------------


def test_readme_passes_and_reports_its_structure(devkit):
    data = ok(devkit.dispatch(README_TOOL, {"readme_text": README}))
    assert data["verdict"] == "pass" and data["file_name"] == "README.md" and data["displayed"] is True
    structure = data["structure"]
    assert structure["headings"][0] == {"level": 1, "text": "Sample Tool", "line": 1, "style": "atx"}
    assert structure["heading_count"] == 3 and structure["first_heading"] == "Sample Tool"
    assert structure["has_usage_section"] is True and structure["has_license_section"] is True
    assert structure["characters"] == len(README) and structure["lines"] >= 11


def test_readme_findings(devkit):
    result = devkit.dispatch(README_TOOL, {"readme_text": FLAWED_README, "file_name": "docs/README.md"})
    data = ok(result)
    assert data["verdict"] == "fail" and data["file_name"] == "docs/README.md"
    assert codes(result) == ["image-relative", "readme-title-binary-ninja", "readme-no-usage", "readme-no-license",
                             "link-relative"]
    assert {item["field"] for item in data["issues"]["items"]} == {"docs/README.md"}
    assert data["structure"]["image_count"] == 1 and data["structure"]["link_count"] == 1
    hidden = devkit.dispatch(README_TOOL, {"readme_text": FLAWED_README, "displayed": False})
    assert codes(hidden) == ["readme-title-binary-ninja", "readme-no-usage", "readme-no-license"]


def test_empty_and_headless_readmes(devkit):
    result = devkit.dispatch(README_TOOL, {"readme_text": ""})
    assert codes(result) == ["readme-empty"]
    assert result["data"]["structure"]["lines"] == 0 and result["data"]["structure"]["first_heading"] is None
    result = devkit.dispatch(README_TOOL, {"readme_text": "just text\n\x00\x01\x02 garbage"})
    assert "readme-no-heading" in codes(result)
    assert devkit.dispatch(README_TOOL, {"readme_text": "# x", "file_name": "   "})["error"]["code"] == "invalid_input"


def test_readme_heading_list_is_capped(devkit):
    text = "".join(f"## Section {index}\n\ntext\n\n" for index in range(adapter.MAX_LISTED + 5))
    result = devkit.dispatch(README_TOOL, {"readme_text": text})
    structure = ok(result)["structure"]
    assert structure["heading_count"] == adapter.MAX_LISTED + 5 and len(structure["headings"]) == adapter.MAX_LISTED
    assert result["meta"]["truncated"] is True


def test_readme_counts_at_the_core_caps_are_flagged_as_lower_bounds(devkit):
    markdown = plugins.import_core("plugin-devkit", "plugin_devkit", "markdown")
    images = "![a](https://example.com/a.png)\n" * (markdown.MAX_IMAGES + 10)
    result = devkit.dispatch(README_TOOL, {"readme_text": "# T\n## Usage\n## License\n" + images, "displayed": False})
    data = ok(result)
    assert data["structure"]["image_count"] == markdown.MAX_IMAGES and data["issues"]["total"] == 0
    assert result["meta"]["truncated"] is True
    assert any("image_count is a lower bound" in warning for warning in result["warnings"])
    long_text = "# T\n## Usage\n## License\n" + "x" * markdown.MAX_CHARS
    result = devkit.dispatch(README_TOOL, {"readme_text": long_text})
    assert "readme-truncated" in codes(result) and result["meta"]["truncated"] is True
    assert any(f"cover the first {markdown.MAX_CHARS}" in warning for warning in result["warnings"])


# ---------------------------------------------------------------------------
# lint_requirements
# ---------------------------------------------------------------------------


def test_requirements_parsed_and_judged(devkit):
    text = "pefile>=2023.2.7\nbinaryninja\n-e git+https://example.com/x.git\nfoo[bar]==1.0 ; python_version > '3.8'\n!!!\n"
    result = devkit.dispatch(REQUIREMENTS_TOOL, {"requirements_text": text, "dependencies_pip": ["pefile", "capstone"]})
    data = ok(result)
    assert data["verdict"] == "fail" and data["compared_with_dependencies_pip"] is True
    assert codes(result) == ["requirements-invalid", "requirements-binaryninja", "requirements-unsupported-option",
                             "dependencies-pip-mismatch"]
    assert data["requirement_count"] == 3
    foo = data["requirements"][2]
    assert foo == {"name": "foo", "normalized_name": "foo", "extras": ["bar"],
                   "specifiers": [{"operator": "==", "version": "1.0"}], "url": None,
                   "marker": foo["marker"], "line": 4}
    assert "python_version" in foo["marker"]


def test_requirements_without_comparison_and_empty(devkit):
    data = ok(devkit.dispatch(REQUIREMENTS_TOOL, {"requirements_text": "pkg @ https://example.com/p.whl\n"}))
    assert data["verdict"] == "pass" and data["compared_with_dependencies_pip"] is False
    assert data["requirements"][0]["url"] == "https://example.com/p.whl"
    empty = ok(devkit.dispatch(REQUIREMENTS_TOOL, {"requirements_text": ""}))
    assert empty["verdict"] == "pass" and empty["requirement_count"] == 0 and empty["requirements"] == []


def test_requirements_list_is_capped(devkit):
    text = "".join(f"package{index}\n" for index in range(adapter.MAX_LISTED + 1))
    result = devkit.dispatch(REQUIREMENTS_TOOL, {"requirements_text": text})
    data = ok(result)
    assert data["requirement_count"] == adapter.MAX_LISTED + 1 and len(data["requirements"]) == adapter.MAX_LISTED
    assert result["meta"]["truncated"] is True


def test_requirement_parts_and_values_are_capped(devkit):
    """Many 1-character specifiers per line expand ~10x as JSON: the listing is bounded and flagged, never an error."""
    specifiers = ",".join(">=1" for _ in range(100))
    text = "".join(f"a{index}{specifiers}\n" for index in range(adapter.MAX_LISTED))
    result = devkit.dispatch(REQUIREMENTS_TOOL, {"requirements_text": text})
    data = ok(result)
    assert data["requirement_count"] == adapter.MAX_LISTED
    assert all(len(item["specifiers"]) == adapter.MAX_REQUIREMENT_PARTS for item in data["requirements"])
    assert result["meta"]["truncated"] is True and any("shortened" in warning for warning in result["warnings"])
    long_url = ok(devkit.dispatch(REQUIREMENTS_TOOL, {"requirements_text": "pkg @ https://example.com/" + "a" * 2000}))
    assert len(long_url["requirements"][0]["url"]) == adapter.MAX_FACT_CHARS


def test_requirement_listing_has_a_byte_budget(devkit):
    extras = ",".join("e" * 40 + str(index) for index in range(adapter.MAX_REQUIREMENT_PARTS))
    text = "".join(f"a{index}[{extras}]\n" for index in range(adapter.MAX_LISTED))
    result = devkit.dispatch(REQUIREMENTS_TOOL, {"requirements_text": text})
    data = ok(result)
    assert data["requirement_count"] == adapter.MAX_LISTED and 0 < len(data["requirements"]) < adapter.MAX_LISTED
    assert len(json.dumps(data["requirements"])) <= adapter.MAX_LISTED_BYTES + 4 * adapter.MAX_LISTED
    assert result["meta"]["truncated"] is True
    assert any(f"capped at {adapter.MAX_LISTED_BYTES} bytes" in warning for warning in result["warnings"])


def _listing_bytes(data) -> int:
    return len(json.dumps(data["requirements"], ensure_ascii=False).encode("utf-8"))


def test_requirement_listing_budget_counts_utf8_bytes(devkit):
    """4-byte characters in URLs and markers: the budget is in UTF-8 bytes, so the result is cut, not lost."""
    emoji = "\U0001F600"
    line = ("a" * 150) + " @ https://x/" + emoji * 502 + ' ; os_name == "' + emoji * 500 + '"'
    text = "\n".join(line for _ in range(adapter.MAX_LISTED))
    result = devkit.dispatch(REQUIREMENTS_TOOL, {"requirements_text": text})
    data = ok(result)
    assert data["requirement_count"] == adapter.MAX_LISTED and 0 < len(data["requirements"]) < adapter.MAX_LISTED
    assert _listing_bytes(data) <= adapter.MAX_LISTED_BYTES + 4 * adapter.MAX_LISTED
    assert result["meta"]["truncated"] is True


def test_requirement_listing_budget_follows_the_response_limit(plugin_registry):
    """A lower configured response limit lowers the listing budget: plain ASCII input is cut, not lost."""
    limit = 512 * 1024
    devkit = plugin_registry(max_response_bytes=limit)
    line = ("a" * 150) + " @ https://x/" + "u" * 502 + ' ; os_name == "' + "m" * 500 + '"'
    text = "\n".join(line for _ in range(adapter.MAX_LISTED))
    result = devkit.dispatch(REQUIREMENTS_TOOL, {"requirements_text": text})
    data = ok(result)
    assert data["requirement_count"] == adapter.MAX_LISTED and 0 < len(data["requirements"]) < adapter.MAX_LISTED
    cap = int(limit * adapter.LISTED_SHARE)
    assert _listing_bytes(data) <= cap + 4 * adapter.MAX_LISTED
    assert any(f"capped at {cap} bytes" in warning for warning in result["warnings"])


# ---------------------------------------------------------------------------
# identify_license, verify_version, list_rules
# ---------------------------------------------------------------------------


def test_identify_license(devkit):
    data = ok(devkit.dispatch(LICENSE_TOOL, {"license_name": "GPL v3", "license_text": MIT}))
    assert (data["family"], data["family_label"], data["version"]) == ("gpl", "GPL", "3")
    assert data["spdx_syntax_valid"] is False and data["text_compared"] is True
    assert [item["code"] for item in data["issues"]] == ["license-name-not-spdx", "license-name-mismatch"]
    assert "GPL-3.0-only" in data["issues"][0]["message"]
    matching = ok(devkit.dispatch(LICENSE_TOOL, {"license_name": "GPL-3.0-only", "license_text": GPL3_HEADER}))
    assert matching["issues"] == [] and matching["spdx_syntax_valid"] is True
    mit = ok(devkit.dispatch(LICENSE_TOOL, {"license_name": "MIT"}))
    assert mit["family"] == "mit" and mit["version"] is None and mit["text_compared"] is False
    unknown = ok(devkit.dispatch(LICENSE_TOOL, {"license_name": "My Own Terms", "license_text": MIT}))
    assert unknown["family"] is None and unknown["text_compared"] is False and unknown["spdx_syntax_valid"] is False
    assert [item["code"] for item in unknown["issues"]] == ["license-name-not-spdx"]
    assert set(unknown) == set(adapter.LICENSE_DATA_SCHEMA["required"])  # no SPDX License List version any more
    assert devkit.dispatch(LICENSE_TOOL, {"license_name": "   "})["error"]["code"] == "invalid_input"


@pytest.mark.parametrize(
    "name, valid",
    [
        ("MIT", True),
        ("  MIT  ", True),  # the plugin judges the stripped name
        ("mit or apache-2.0", True),  # operators in any case
        ("(MIT OR Apache-2.0) AND BSD-3-Clause", True),
        ("GPL-2.0+ WITH Classpath-exception-2.0", True),
        ("LicenseRef-Custom", True),
        ("DocumentRef-spdx-tool-1.2:LicenseRef-MIT-Style-2", True),
        ("Not-A-Listed-License-9.9", True),  # syntax only: no SPDX License List is consulted
        ("GPL-2.0", True),  # deprecated on the SPDX list, but of valid form and no longer reported
        ("MIT OR", False),
        ("MIT AND (Apache-2.0", False),
        ("MIT)", False),
        ("Apache-2.0 WITH", False),
        ("(MIT) WITH Classpath-exception-2.0", False),  # WITH follows a single identifier only
        ("MIT Apache-2.0", False),
        ("GPL v3", False),
        ("MIT/X11", False),
        ("---", False),
    ],
)
def test_identify_license_checks_spdx_syntax_only(devkit, name, valid):
    """spdx_syntax_valid is the plugin's form check, and license-name-not-spdx is reported exactly when it fails."""
    licenses = plugins.import_core("plugin-devkit", "plugin_devkit", "licenses")
    data = ok(devkit.dispatch(LICENSE_TOOL, {"license_name": name}))
    assert data["spdx_syntax_valid"] is valid
    assert data["spdx_syntax_valid"] is licenses.is_spdx_expression(name.strip())
    assert ("license-name-not-spdx" in [item["code"] for item in data["issues"]]) is (not valid)
    assert "license-name-spdx-deprecated" not in [item["code"] for item in data["issues"]]


def test_identify_license_reports_exactly_the_plugin_findings(devkit):
    """The findings are core.licenses.license_name_issues, unchanged, for named and unnamed families alike."""
    licenses = plugins.import_core("plugin-devkit", "plugin_devkit", "licenses")
    bsd3 = "Redistribution and use in source and binary forms ... may be used to endorse or promote products"
    for name, text in (("GPL v3", MIT), ("GPL-2.0-only", GPL3_HEADER), ("BSD 2-Clause", bsd3), ("New BSD", bsd3),
                       ("Apache 2", MIT), ("Custom", None), ("LicenseRef-Mine", MIT)):
        arguments = {"license_name": name} if text is None else {"license_name": name, "license_text": text}
        data = ok(devkit.dispatch(LICENSE_TOOL, arguments))
        expected = [
            {"severity": issue.severity, "code": issue.code or None, "field": issue.field, "line": issue.line,
             "message": issue.message}
            for issue in licenses.license_name_issues(name, text)
        ]
        assert data["issues"] == expected, name
    looks_like = ok(devkit.dispatch(LICENSE_TOOL, {"license_name": "BSD 2-Clause", "license_text": bsd3}))
    assert looks_like["version"] == "2" and looks_like["spdx_syntax_valid"] is False
    assert "3-clause text" in looks_like["issues"][-1]["message"]


@pytest.mark.parametrize(
    "version, status, releasable, normalized, server",
    [
        ("1.0.0", "ok", True, "1.0.0", "1.0.0"),
        ("1.2", "ok", True, "1.2.0", "1.2.0"),
        ("v1.2", "loose", False, None, "1.2.0"),
        ("1.0.0-beta", "loose", False, None, None),
        ("01.2.3", "loose", False, None, "1.2.3"),
        ("12345678901234567.0.0", "ok", False, "12345678901234567.0.0", "12345678901234567.0.0"),
        ("garbage", "invalid", False, None, None),
        ("", "invalid", False, None, None),
    ],
)
def test_verify_version(devkit, version, status, releasable, normalized, server):
    data = ok(devkit.dispatch(VERSION_TOOL, {"version": version}))
    assert (data["status"], data["releasable"], data["normalized"], data["server_version"]) == \
        (status, releasable, normalized, server)
    assert (data["problem"] is None) == (status == "ok")
    assert data["tag_candidates"] == ([version, "v" + version] if status == "ok" else [])
    assert data["core_version"] is None and data["core_build"] is None


def test_verify_version_reads_core_builds(devkit):
    data = ok(devkit.dispatch(VERSION_TOOL, {"version": "1.0.0", "core_version": "5.0.7290-stable"}))
    assert data["core_build"] == 7290 and data["core_version"] == "5.0.7290-stable"
    result = devkit.dispatch(VERSION_TOOL, {"version": "1.0.0", "core_version": "nightly"})
    assert ok(result)["core_build"] is None
    assert result["warnings"] == ['core_version "nightly" holds no Binary Ninja build number']


def test_list_rules(devkit):
    rules = plugins.import_core("plugin-devkit", "plugin_devkit", "rules")
    everything = ok(devkit.dispatch(RULES_TOOL, {}))
    assert everything["rules"]["total"] == len(rules.RULES) and everything["checkers"] == list(rules.CHECKERS)
    readme = ok(devkit.dispatch(RULES_TOOL, {"checker": "readme", "severity": "error"}))["rules"]["items"]
    assert [rule["code"] for rule in readme] == ["readme-invalid", "readme-empty"]
    one = ok(devkit.dispatch(RULES_TOOL, {"code": "missing-key"}))["rules"]["items"]
    assert one == [{"code": "missing-key", "severity": "error", "checker": "manifest",
                    "summary": rules.RULES_BY_CODE["missing-key"].summary}]
    none = devkit.dispatch(RULES_TOOL, {"code": "no-such-rule"})
    assert ok(none)["rules"]["total"] == 0 and "no-such-rule" in none["warnings"][0]
    paged = devkit.dispatch(RULES_TOOL, {"limit": 5})
    assert ok(paged)["rules"]["returned"] == 5 and paged["meta"]["truncated"] is True
    assert devkit.dispatch(RULES_TOOL, {"checker": "nope"})["error"]["code"] == "invalid_input"


def test_a_call_past_its_deadline_times_out(devkit):
    result = devkit.dispatch(TEXT, {"manifest_text": manifest_text()}, deadline=time.monotonic() - 1)
    assert result["error"]["code"] == "timeout"


# ---------------------------------------------------------------------------
# real system binaries (opt-in; never on CI)
# ---------------------------------------------------------------------------


@requires_real_binaries
def test_real_system_binaries_are_not_plugin_files(plugin_registry):
    binaries = system_binaries()
    if not binaries:
        pytest.skip("no system binaries found on this machine")
    for binary in binaries:
        devkit = plugin_registry(allowed_roots=(os.path.dirname(binary),))
        result = devkit.dispatch(FILE, {"path": binary})
        assert result["error"]["code"] == "unsupported_binary", binary
        assert result["meta"]["inputs"][0]["format"] == result["error"]["details"]["format"]
        assert result["meta"]["bytes_read"] == os.path.getsize(binary)


@requires_real_binaries
@pytest.mark.skipif(os.name != "nt", reason="names Windows system binaries")
def test_notepad_and_cmd_are_refused_in_every_role_and_the_core_agrees_they_are_not_manifests(plugin_registry, tmp_path):
    """The refusal is the meaningful answer: the plugin's own folder lint, given the same bytes as plugin.json,
    can only say the file is not valid JSON."""
    system32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
    binaries = [os.path.join(system32, name) for name in ("notepad.exe", "cmd.exe")]
    binaries = [os.path.realpath(path) for path in binaries if os.path.isfile(path)]
    if not binaries:
        pytest.skip("notepad.exe / cmd.exe not found")
    devkit = plugin_registry(allowed_roots=(system32, str(tmp_path)))
    good = write(tmp_path, "plugin.json", manifest_text())
    repo = plugins.import_core("plugin-devkit", "plugin_devkit", "repo")
    for binary in binaries:
        for role, name in (("path", "plugin.json"), ("license_path", "LICENSE"), ("readme_path", "README.md"),
                           ("requirements_path", "requirements.txt")):
            arguments = {"path": binary} if role == "path" else {"path": good, role: binary}
            error = devkit.dispatch(FILE, arguments)["error"]
            assert error["code"] == "unsupported_binary" and error["details"] == {"format": "pe", "role": name}
        folder = tmp_path / os.path.basename(binary)
        folder.mkdir()
        with open(binary, "rb") as handle:
            (folder / "plugin.json").write_bytes(handle.read())
        core_codes = [issue.code for issue in repo.lint_folder(str(folder))]
        assert core_codes[0] in ("manifest-invalid-json", "file-too-large") and "manifest-missing" not in core_codes
