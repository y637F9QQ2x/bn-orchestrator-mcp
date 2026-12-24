"""The README documents the shipped catalogue and configuration exactly (it cannot drift from the code)."""

from __future__ import annotations

import collections
import json
import os
import re

from bn_orchestrator import config as config_module
from bn_orchestrator.config import Config
from bn_orchestrator.registry import Registry
from conftest import REPO_ROOT

#: A row of a catalog table: | plugin (Name) or nothing | `tool` | `requirement` | title |
_ROW = re.compile(r"^\| (?P<plugin>[^|]*) \| `(?P<tool>[a-z0-9-]+\.[a-z0-9_]+)` \| `(?P<requirement>[a-z_]+)` \| "
                  r"(?P<title>[^|]+?) \|$")


def readme() -> str:
    with open(os.path.join(REPO_ROOT, "README.md"), encoding="utf-8") as handle:
        return handle.read()


def catalog_section(text: str) -> str:
    start = text.index("\n## Tool catalog\n")
    return text[start:text.index("\n## ", start + 1)]


def shipped():
    return Registry.discover(Config()).list_tools()


def test_the_catalog_lists_every_plugin_tool_once_with_its_requirement_and_title():
    rows = [match.groupdict() for match in map(_ROW.match, catalog_section(readme()).splitlines()) if match]
    listed = collections.Counter(row["tool"] for row in rows)
    assert [tool for tool, count in listed.items() if count > 1] == []
    expected = {spec.name: (spec.requirement, spec.title) for spec in shipped() if spec.plugin != "orchestrator"}
    found = {row["tool"]: (row["requirement"], row["title"]) for row in rows}
    assert sorted(set(expected) - set(found)) == [], "tools missing from the README catalog"
    assert sorted(set(found) - set(expected)) == [], "README catalog rows for tools that do not exist"
    wrong = {tool: (found[tool], expected[tool]) for tool in expected if found[tool] != expected[tool]}
    assert wrong == {}, "README rows whose requirement or title differ from the tool (found, expected)"
    # a plugin's rows sit together, introduced once by "plugin-id (Name)"
    plugins = [row["plugin"].split(" ")[0] for row in rows if row["plugin"].strip()]
    assert len(plugins) == len(set(plugins)) == len({tool.split(".")[0] for tool in found})
    current = None
    for row in rows:
        current = row["plugin"].split(" ")[0] if row["plugin"].strip() else current
        assert row["tool"].split(".")[0] == current, row["tool"]


def test_the_stated_counts_match_the_catalogue():
    text = " ".join(readme().split())  # paragraphs rewrap freely
    specs = shipped()
    every = collections.Counter(spec.requirement for spec in specs)
    plugin = collections.Counter(spec.requirement for spec in specs if spec.plugin != "orchestrator")
    own = len(specs) - sum(plugin.values())
    assert (f"It offers **{len(specs)} tools**: {own} `orchestrator.*` tools of its own and {sum(plugin.values())} "
            "tools over the cores of the 83 plugins.") in text
    assert (f"By requirement, {every['raw_bytes']} tools read a file (`raw_bytes`), {every['bn_analysis']} take data "
            f"from Binary Ninja (`bn_analysis`) and {every['none']} need only their arguments (`none`)") in text
    assert (f"{len(specs)} tools: {own} `orchestrator.*` tools") in text
    assert (f"and {sum(plugin.values())} plugin tools, of which {plugin['raw_bytes']} read a file (`raw_bytes`), "
            f"{plugin['bn_analysis']} take Binary Ninja data (`bn_analysis`) and {plugin['none']} need only their "
            "arguments (`none`)") in text
    assert (f"Counting the orchestrator's own: {every['raw_bytes']} `raw_bytes`, {every['bn_analysis']} "
            f"`bn_analysis`, {every['none']} `none`.") in text
    assert f"The {every['bn_analysis']} `bn_analysis` tools need data that only Binary Ninja has" in text


def test_the_orchestrator_tools_are_documented():
    text = readme()
    for spec in shipped():
        if spec.plugin == "orchestrator":
            assert re.search(rf"^\| `{re.escape(spec.name)}` \| `{spec.requirement}` \| ", text, re.MULTILINE), spec.name


def test_every_setting_is_documented():
    text = readme()
    names = {value for key, value in vars(config_module).items() if key.startswith("ENV_")}
    names |= {"BN_ORCH_LOG_LEVEL", "BN_EXTENSIONS_PATH"}
    for name in sorted(names):
        assert re.search(rf"^\| `{name}` \| ", text, re.MULTILINE), f"{name} is missing from the configuration table"


def test_the_adapter_contract_counts_every_plugin_tool():
    with open(os.path.join(REPO_ROOT, "docs", "adapter-contract.md"), encoding="utf-8") as handle:
        section = handle.read().split("\n## 18. The 83 plugins\n", 1)[1]
    counts = collections.defaultdict(collections.Counter)
    for spec in shipped():
        if spec.plugin != "orchestrator":
            counts[spec.plugin][spec.requirement] += 1
    row = re.compile(r"^\| ([a-z0-9-]+) \| [a-z_]+ \| (\d+) \| (\d+) \| (\d+) \| (\d+) \|$", re.MULTILINE)
    found = {match.group(1): tuple(int(match.group(index)) for index in range(2, 6)) for match in row.finditer(section)}
    expected = {plugin: (c["raw_bytes"], c["bn_analysis"], c["none"], sum(c.values())) for plugin, c in counts.items()}
    assert found == expected
    total = tuple(sum(values[index] for values in expected.values()) for index in range(4))
    assert "| **all 83** | | **%d** | **%d** | **%d** | **%d** |" % total in section


def test_the_clone_loop_names_every_plugin_at_its_pinned_tag():
    from bn_orchestrator.plugins import KNOWN_PLUGINS

    text = readme()
    loop = text.split("for spec in ", 1)[1].split("; do", 1)[0]
    specs = [token.split("@") for token in loop.replace("\\", " ").split()]
    assert all(len(spec) == 2 for spec in specs), specs
    assert sorted(plugin for plugin, _ in specs) == sorted(KNOWN_PLUGINS)
    for plugin, ref in specs:
        with open(os.path.join(REPO_ROOT, "bn_orchestrator", "manifest", f"{plugin}.json"), encoding="utf-8") as handle:
            assert ref == json.load(handle)["source"]["ref"], plugin
    assert '--branch "$ref"' in text and "--branch $ref " in text  # the sh and the PowerShell loop
    assert not re.search(r"--branch \d", text), "a clone command names a fixed tag instead of the pinned one"


def test_claude_is_named_only_as_the_claude_code_client():
    assert re.findall("Cl" + r"aude(?! Code\b)", readme()) == []


def test_the_readme_states_the_gzip_member_cap():
    from bn_orchestrator.adapters.base import MAX_GZIP_MEMBERS

    assert f"holds at most {MAX_GZIP_MEMBERS} gzip members" in " ".join(readme().split())


def test_the_documented_ci_matrix_is_the_one_ci_runs():
    with open(os.path.join(REPO_ROOT, ".github", "workflows", "ci.yml"), encoding="utf-8") as handle:
        ci = handle.read()
    systems = re.search(r"^\s*os: \[([^\]]*)\]", ci, re.MULTILINE).group(1)
    shown = {"ubuntu-latest": "ubuntu", "windows-latest": "Windows", "macos-latest": "macOS"}
    names = "/".join(shown[item.strip()] for item in systems.split(","))
    versions = re.findall(r'"(3\.\d+)"', re.search(r"^\s*python-version: \[([^\]]*)\]", ci, re.MULTILINE).group(1))
    stated = f"{names} x Python {versions[0]}-{versions[-1]}"
    with open(os.path.join(REPO_ROOT, "docs", "adapter-contract.md"), encoding="utf-8") as handle:
        contract = handle.read()
    for document in (readme(), contract):
        text = " ".join(document.split())
        assert stated in text
        assert len(re.findall(r"[A-Za-z]+(?:/[A-Za-z]+)+ x Python 3\.\d+-3\.\d+", text)) == text.count(stated)


def test_the_stated_prefixed_tool_name_lengths_are_right():
    """The README names every underscore tool name that exceeds 64 characters with the default server prefix."""
    from bn_orchestrator.registry import alias_of

    text = " ".join(readme().split())
    names = [alias_of(spec.name) for spec in shipped()]
    over = sorted(f"mcp__bn-orchestrator__{name}" for name in names if len(f"mcp__bn-orchestrator__{name}") > 64)
    stated = re.search(r"every name stays within 64 characters except (.+?); for a client", text).group(1)
    assert stated == ", ".join(f"`{name}` ({len(name)} characters)" for name in over)
    longest_short = max(len(f"mcp__bno__{name}") for name in names)
    assert longest_short <= 64
    assert f"such as `bno` (the longest name is then {longest_short} characters)" in text


def test_the_adapter_contract_names_test_files_that_exist():
    with open(os.path.join(REPO_ROOT, "docs", "adapter-contract.md"), encoding="utf-8") as handle:
        text = handle.read()
    named = sorted(set(re.findall(r"tests/[A-Za-z0-9_/<>.-]+\.py", text)))
    assert "tests/adapters/test_<plugin_module>.py" in named
    for path in named:
        if "<" in path:  # a placeholder: it must follow the layout of the real adapter tests
            assert path == "tests/adapters/test_<plugin_module>.py", path
        else:
            assert os.path.isfile(os.path.join(REPO_ROOT, *path.split("/"))), path
