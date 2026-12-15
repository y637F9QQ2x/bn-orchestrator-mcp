"""Per-plugin manifest fragments: ``bn_orchestrator/manifest/<plugin-id>.json``.

A fragment records, for one plugin, which tools the orchestrator exposes and
where CI fetches the plugin from.  The test suite checks that fragments and
adapters agree exactly (names, requirements, ``bn_sources``), so the
catalogue can never drift silently.  A plugin that deliberately exposes no
tools (its core only makes sense inside a live Binary Ninja session) has a
fragment with ``"tools": []`` and a ``"note"`` saying why, and no adapter.

Format (``manifest_version`` 1)::

    {
      "manifest_version": 1,
      "plugin_id": "pe-triage",
      "package": "pe_triage",
      "source": {"repo": "<owner>/pe-triage", "ref": "1.0.0"},
      "tools": [
        {"name": "pe-triage.scan", "requirement": "raw_bytes", "bn_sources": []}
      ],
      "note": "optional free text"
    }

``source.ref`` is the plugin's release tag (or a branch name): CI clones it
with ``git clone --branch``, which does not accept commit hashes.
"""

from __future__ import annotations

import json
import re
from importlib import resources
from typing import Any, Dict, List

from ..envelope import BN_ANALYSIS, REQUIREMENTS
from ..errors import RegistrationError
from ..plugins import KNOWN_PLUGINS

__all__ = ["FRAGMENT_VERSION", "MAX_FRAGMENT_BYTES", "load_fragments", "validate_fragment"]

FRAGMENT_VERSION = 1
MAX_FRAGMENT_BYTES = 256 * 1024
_TOP_KEYS = frozenset({"manifest_version", "plugin_id", "package", "source", "tools", "note"})
_REQUIRED_KEYS = frozenset({"manifest_version", "plugin_id", "package", "source", "tools"})
_TOOL_KEYS = frozenset({"name", "requirement", "bn_sources"})
_REPO = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
_REF = re.compile(r"^[A-Za-z0-9_./-]{1,100}$")


def _fail(filename: str, message: str) -> RegistrationError:
    return RegistrationError(f"manifest fragment {filename}: {message}")


def validate_fragment(document: Any, filename: str) -> Dict[str, Any]:
    """Return ``document`` when it is a valid fragment named ``filename``, else raise :class:`RegistrationError`."""
    if not isinstance(document, dict):
        raise _fail(filename, "must be a JSON object")
    keys = set(document)
    if not _REQUIRED_KEYS <= keys <= _TOP_KEYS:
        raise _fail(filename, f"keys must be {sorted(_REQUIRED_KEYS)} (plus optional 'note'), got {sorted(keys)}")
    if document["manifest_version"] != FRAGMENT_VERSION or isinstance(document["manifest_version"], bool):
        raise _fail(filename, f"manifest_version must be {FRAGMENT_VERSION}")
    plugin_id = document["plugin_id"]
    if not isinstance(plugin_id, str) or plugin_id not in KNOWN_PLUGINS:
        raise _fail(filename, f"unknown plugin id {plugin_id!r}")
    if filename != f"{plugin_id}.json":
        raise _fail(filename, f"must be named {plugin_id}.json")
    if document["package"] != KNOWN_PLUGINS[plugin_id]:
        raise _fail(filename, f"package must be {KNOWN_PLUGINS[plugin_id]!r}")
    source = document["source"]
    if (
        not isinstance(source, dict)
        or set(source) != {"repo", "ref"}
        or not isinstance(source["repo"], str)
        or not _REPO.fullmatch(source["repo"])
        or not isinstance(source["ref"], str)
        or not _REF.fullmatch(source["ref"])
    ):
        raise _fail(filename, "source must be {'repo': '<owner>/<name>', 'ref': '<release tag>'}")
    if "note" in document and (not isinstance(document["note"], str) or len(document["note"]) > 2000):
        raise _fail(filename, "note must be a string of at most 2000 characters")
    tools = document["tools"]
    if not isinstance(tools, list):
        raise _fail(filename, "tools must be a list")
    if not tools and not document.get("note"):
        raise _fail(filename, "a plugin without tools needs a note explaining why")
    names = set()
    for index, tool in enumerate(tools):
        where = f"tools[{index}]"
        if not isinstance(tool, dict) or set(tool) != _TOOL_KEYS:
            raise _fail(filename, f"{where} must have exactly {sorted(_TOOL_KEYS)}")
        name = tool["name"]
        if not isinstance(name, str) or not name.startswith(plugin_id + ".") or name in names:
            raise _fail(filename, f"{where} name must be a unique '{plugin_id}.<verb>'")
        names.add(name)
        if tool["requirement"] not in REQUIREMENTS:
            raise _fail(filename, f"{where} requirement must be one of {', '.join(REQUIREMENTS)}")
        sources = tool["bn_sources"]
        if not isinstance(sources, list) or not all(isinstance(item, str) and item for item in sources):
            raise _fail(filename, f"{where} bn_sources must be a list of strings")
        if (tool["requirement"] == BN_ANALYSIS) != bool(sources):
            raise _fail(filename, f"{where} bn_sources must be non-empty exactly for bn_analysis tools")
    return document


def load_fragments() -> List[Dict[str, Any]]:
    """Every bundled fragment, validated, sorted by plugin id."""
    fragments = []
    for entry in sorted(resources.files(__name__).iterdir(), key=lambda item: item.name):
        if not entry.name.endswith(".json"):
            continue
        raw = entry.read_bytes()
        if len(raw) > MAX_FRAGMENT_BYTES:
            raise _fail(entry.name, f"is larger than {MAX_FRAGMENT_BYTES} bytes")
        try:
            document = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            raise _fail(entry.name, f"is not valid UTF-8 JSON ({exc})") from None
        fragments.append(validate_fragment(document, entry.name))
    return fragments
