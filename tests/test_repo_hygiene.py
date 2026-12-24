"""Repository rules of the suite: authorship, licensing, line endings, no attribution, no unsafe calls."""

from __future__ import annotations

import ast
import os
import re

import pytest

from conftest import REPO_ROOT

AUTHOR = "Kazuma Matsumoto"
TEXT_SUFFIXES = (".py", ".md", ".json", ".toml", ".yml", ".yaml", ".txt", ".cfg", ".ini")
SKIPPED_DIRS = {".git", "__pycache__", ".pytest_cache", "build", "dist", ".venv", "venv", "htmlcov"}
# Assembled from pieces so that this file does not contain the phrases it forbids.
FORBIDDEN_PHRASES = [
    "co-" + "authored-by",
    "generated with " + "cla" + "ude",
    "anth" + "ropic",
    "noreply@" + "anth" + "ropic",
]


def repo_files(suffixes=TEXT_SUFFIXES):
    for directory, subdirs, files in os.walk(REPO_ROOT):
        subdirs[:] = [name for name in subdirs if name not in SKIPPED_DIRS and not name.endswith(".egg-info")]
        for name in files:
            if name.endswith(suffixes) or name in ("LICENSE", ".gitattributes", ".gitignore"):
                yield os.path.join(directory, name)


def read_bytes(path):
    with open(path, "rb") as handle:
        return handle.read()


def test_license():
    data = read_bytes(os.path.join(REPO_ROOT, "LICENSE"))
    assert b"\r" not in data
    text = data.decode("utf-8")
    assert text.startswith("MIT License\n\nCopyright (c) ")
    assert f"Copyright (c) 2026 {AUTHOR}\n" in text
    assert text.endswith("SOFTWARE.\n")


def test_gitattributes_forces_lf():
    assert read_bytes(os.path.join(REPO_ROOT, ".gitattributes")) == b"* text=auto eol=lf\n"


def test_pyproject_metadata():
    text = read_bytes(os.path.join(REPO_ROOT, "pyproject.toml")).decode("utf-8")
    assert re.search(r'^name = "bn-orchestrator-mcp"$', text, re.MULTILINE)
    assert f'authors = [{{ name = "{AUTHOR}" }}]' in text
    assert 'requires-python = ">=3.10"' in text
    assert 'bn-orchestrator-mcp = "bn_orchestrator.server:main"' in text
    assert '"mcp>=' in text
    assert 'license = "MIT"' in text


def test_versions_agree():
    import bn_orchestrator

    version = bn_orchestrator.__version__
    pyproject = read_bytes(os.path.join(REPO_ROOT, "pyproject.toml")).decode("utf-8")
    assert re.search(rf'^version = "{re.escape(version)}"$', pyproject, re.MULTILINE)
    readme = read_bytes(os.path.join(REPO_ROOT, "README.md")).decode("utf-8")
    assert re.findall(r"\*\*Status:\*\* (\d+\.\d+\.\d+)\.", readme) == [version]
    for wheel_version in re.findall(r"bn_orchestrator_mcp-([^-\s]+)-", readme):
        assert wheel_version == version


#: A personal or machine path (a Windows workspace or home directory, a Unix or macOS home directory).
MACHINE_PATH = re.compile(r"(?i)C:(\\|/)+(Tools|Users)\b|/home/[a-z]|/Users/[A-Za-z]")


def shipped_text_files():
    """README.md, pyproject.toml, docs/ and the package (tests/ holds synthetic fixture paths, which are data)."""
    shipped_dirs = tuple(os.path.join(REPO_ROOT, name) + os.sep for name in ("bn_orchestrator", "docs"))
    top_level = {os.path.join(REPO_ROOT, name) for name in ("README.md", "pyproject.toml")}
    for path in repo_files():
        if path in top_level or path.startswith(shipped_dirs):
            yield path


def test_no_machine_paths_in_shipped_text():
    files = list(shipped_text_files())
    assert os.path.join(REPO_ROOT, "README.md") in files and os.path.join(REPO_ROOT, "pyproject.toml") in files
    for path in files:
        match = MACHINE_PATH.search(read_bytes(path).decode("utf-8"))
        assert match is None, f"{path} contains a machine path: {match.group(0)!r}"


def test_the_machine_path_check_catches_paths():
    for text in ("C:" + r"\Tools\example-suite", "C:/Users/me", r'"C:\\Users\\me"', "/home/me/venv", "/Users/me/x"):
        assert MACHINE_PATH.search(text), text
    for text in (r'"C:\\path\\to\\bn-extensions"', r"$HOME\bn-extensions", "/path/to/venv/bin/python", "~/samples",
                 r"%LOCALAPPDATA%\Programs\Python"):
        assert MACHINE_PATH.search(text) is None, text


def test_readme_names_the_author():
    assert AUTHOR in read_bytes(os.path.join(REPO_ROOT, "README.md")).decode("utf-8")


def test_text_files_use_lf_and_utf8():
    for path in repo_files():
        data = read_bytes(path)
        assert b"\r" not in data, f"{path} has CR characters"
        data.decode("utf-8")
        if data:
            assert data.endswith(b"\n"), f"{path} lacks a final newline"


def test_no_ai_attribution_anywhere():
    for path in repo_files():
        text = read_bytes(path).decode("utf-8").lower()
        for phrase in FORBIDDEN_PHRASES:
            assert phrase not in text, f"{path} contains a forbidden attribution phrase"


def _imports_and_calls(path):
    tree = ast.parse(read_bytes(path).decode("utf-8"), filename=path)
    imported, called = set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            imported.add(node.module.split(".")[0])
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            called.add(node.func.id)
        elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
              and isinstance(node.func.value, ast.Name)):
            called.add(f"{node.func.value.id}.{node.func.attr}")
    return imported, called


@pytest.mark.parametrize("module", ["binaryninja", "binaryninjaui", "subprocess", "socket", "urllib", "http",
                                    "requests", "ctypes", "multiprocessing", "pickle", "marshal", "ssl", "ftplib",
                                    "smtplib", "shelve", "webbrowser", "asyncio"])
def test_package_never_imports_unsafe_modules(module):
    package = os.path.join(REPO_ROOT, "bn_orchestrator")
    for path in repo_files((".py",)):
        if not path.startswith(package):
            continue
        imported, _ = _imports_and_calls(path)
        assert module not in imported, f"{path} imports {module}"


UNSAFE_OS_CALLS = {"os.system", "os.popen", "os.startfile", "os.fork", "os.remove", "os.unlink"}


def unsafe_os_calls(called):
    return sorted(name for name in called
                  if name in UNSAFE_OS_CALLS or name.startswith(("os.spawn", "os.exec")))


def test_package_never_calls_unsafe_os_functions():
    package = os.path.join(REPO_ROOT, "bn_orchestrator")
    for path in repo_files((".py",)):
        if path.startswith(package):
            _, called = _imports_and_calls(path)
            assert unsafe_os_calls(called) == [], path


def test_the_os_call_check_catches_violations(tmp_path):
    module = tmp_path / "bad.py"
    module.write_text("import os\nos.system('x')\nos.spawnv(0, 'a', [])\nos.execv('a', [])\nos.path.join('a')\n",
                      encoding="utf-8")
    _, called = _imports_and_calls(str(module))
    assert unsafe_os_calls(called) == ["os.execv", "os.spawnv", "os.system"]


def test_package_never_evaluates_code():
    package = os.path.join(REPO_ROOT, "bn_orchestrator")
    for path in repo_files((".py",)):
        if path.startswith(package):
            _, called = _imports_and_calls(path)
            assert not called & {"eval", "exec", "compile", "__import__"}, path


ADAPTERS_DIR = os.path.join(REPO_ROOT, "bn_orchestrator", "adapters")
#: Modules an adapter has no business importing: files are read only through ctx.binary / ctx.load, plugin cores
#: are imported only through ctx.import_core, and nothing touches sys.path, the environment or the process.
ADAPTER_FORBIDDEN_IMPORTS = {
    "os", "sys", "pathlib", "shutil", "tempfile", "glob", "io", "codecs", "mmap", "importlib", "runpy", "pkgutil",
    "zipimport", "pty", "signal", "asyncio", "sqlite3", "webbrowser",
}
ADAPTER_FORBIDDEN_CALLS = {"open", "eval", "exec", "compile", "__import__", "input", "breakpoint"}


def adapter_violations(directory):
    """``(file, problem)`` for every adapter module (not ``base``) that bypasses the adapter contract."""
    problems = []
    for name in sorted(os.listdir(directory)):
        if not name.endswith(".py") or name in ("__init__.py", "base.py"):
            continue
        path = os.path.join(directory, name)
        imported, called = _imports_and_calls(path)
        problems += [(name, f"imports {module}") for module in sorted(imported & ADAPTER_FORBIDDEN_IMPORTS)]
        problems += [(name, f"calls {function}()") for function in sorted(called & ADAPTER_FORBIDDEN_CALLS)]
    return problems


def test_adapters_reach_files_and_cores_only_through_the_contract():
    assert adapter_violations(ADAPTERS_DIR) == []


def test_the_adapter_check_catches_violations(tmp_path):
    (tmp_path / "base.py").write_text("import os\n", encoding="utf-8")  # base is the framework, not an adapter
    (tmp_path / "pe_triage.py").write_text("import os.path\nfrom pathlib import Path\n", encoding="utf-8")
    (tmp_path / "_helpers.py").write_text("data = open('x', 'rb').read()\n", encoding="utf-8")
    (tmp_path / "call_paths.py").write_text("import time\nfrom .base import define_tool\n", encoding="utf-8")
    assert adapter_violations(str(tmp_path)) == [
        ("_helpers.py", "calls open()"),
        ("pe_triage.py", "imports os"),
        ("pe_triage.py", "imports pathlib"),
    ]
