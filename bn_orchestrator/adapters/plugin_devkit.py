"""Adapter for the plugin-devkit plugin (Author Devkit): checks of a plugin's own files.

Author Devkit is a developer tool: it lints a Binary Ninja plugin's ``plugin.json``, ``LICENSE``,
``README.md`` and ``requirements.txt`` the way the Extension Manager and the official release action
judge them.  Its core never looks at a binary under analysis, so no tool here is ``bn_analysis``: there
is no IL, cross-reference or decompiler input to the core at all.

* ``plugin-devkit.lint_manifest_file`` (``raw_bytes``): the plugin's Lint Plugin Folder command for
  files named one by one -- ``plugin.json`` (``path``) plus optional ``license_path``, ``readme_path``
  and ``requirements_path``, read through the secure loader and decoded exactly as
  ``core.repo.load_repo`` decodes them, then judged by ``core.repo.lint_manifest_files``.
* ``plugin-devkit.lint_manifest`` (``none``): the same checks on texts passed in the arguments.
* ``plugin-devkit.lint_readme`` (``none``): the Check README command (``core.readme_checker.check_readme``)
  plus the heading/image/link structure ``core.markdown`` finds.
* ``plugin-devkit.lint_requirements`` (``none``): ``requirements.txt`` parsing and findings
  (``core.requirements``), optionally compared with ``dependencies.pip``.
* ``plugin-devkit.identify_license`` (``none``): what a ``license.name`` names and whether it is written in
  the form of an SPDX license expression (``core.licenses``).  The SPDX check is syntax only: the plugin
  bundles no SPDX License List, so an unknown or deprecated identifier of valid form is not detected.
* ``plugin-devkit.verify_version`` (``none``): a ``version`` value as the manifest linter and the release
  pipeline judge it (``core.versions``).
* ``plugin-devkit.list_rules`` (``none``): the rule catalogue every finding code comes from (``core.rules``).

Core functions that take a path (``repo.load_repo``, ``repo.lint_folder``, ``release_checker.*``,
``fsutil.*``) or write files (``scaffold`` output through ``fsutil.write_tree``) are never called.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..errors import InputError, UnsupportedBinaryError
from .base import (
    NONE,
    PATH_SCHEMA,
    RAW_BYTES,
    CallContext,
    ToolResult,
    define_tool,
    limit_schema,
    object_schema,
    offset_schema,
)

PLUGIN_ID = "plugin-devkit"
PACKAGE = "plugin_devkit"

#: plugin_devkit.core.jsonsafe.MAX_MANIFEST_BYTES: the core refuses a larger plugin.json.
MAX_MANIFEST_BYTES = 1 << 20
#: plugin_devkit.core.repo.MAX_LICENSE_BYTES.
MAX_LICENSE_BYTES = 1 << 20
#: plugin_devkit.core.repo.MAX_README_BYTES (the README checks themselves look at the first 1,000,000 characters).
MAX_README_BYTES = 4 << 20
#: plugin_devkit.core.requirements.MAX_REQUIREMENTS_BYTES.
MAX_REQUIREMENTS_BYTES = 1 << 20
#: plugin_devkit.core.requirements.MAX_REQUIREMENTS: the core parses at most this many requirements.
MAX_REQUIREMENTS = 5000
#: plugin_devkit.core.licenses.MAX_NAME: longer license names are not interpreted by the core.
MAX_LICENSE_NAME = 256
#: plugin_devkit.core.repo.MAX_DUPLICATE_REPORTS: duplicate plugin.json keys reported at most.
MAX_DUPLICATE_REPORTS = 20
#: Headings and requirements listed at most (the findings are the paginated list of those tools).
MAX_LISTED = 500
#: Characters kept of a manifest value echoed back in ``data.manifest`` (the findings quote values themselves).
MAX_FACT_CHARS = 512
#: Extras and version specifiers listed at most per parsed requirement (real requirements have a handful).
MAX_REQUIREMENT_PARTS = 32
#: JSON bytes the ``requirements`` listing of lint_requirements may take: a hostile requirements.txt of under
#: 1 MiB (500 lines of 1-character extras or ``>=1`` specifiers) would otherwise expand past the server's
#: response limit and lose the whole result to ``limit_exceeded``.
MAX_LISTED_BYTES = 768 * 1024
#: Share of the configured response limit the ``requirements`` listing may take (768 KiB of the default 2 MiB),
#: so a lower ``max_response_bytes`` lowers the listing budget with it.
LISTED_SHARE = 0.375
MAX_SAFE_INTEGER = (1 << 53) - 1
#: Binary Ninja build numbers accepted as ``running_build`` (core.options.Options wants a positive int).
MAX_BUILD = 999_999_999
#: Formats of an executable image: never a plugin.json, LICENSE, README.md or requirements.txt.
EXECUTABLE_FORMATS = ("pe", "elf", "macho", "macho_fat")

MANIFEST = "plugin.json"  # core.linter.MANIFEST
LICENSE = "LICENSE"  # core.linter.LICENSE
README = "README.md"  # core.linter.README / core.readme_checker.README
REQUIREMENTS = "requirements.txt"  # core.requirements.REQUIREMENTS
SEVERITIES = ("error", "warning", "info")  # core.issues.SEVERITIES
CHECKERS = ("manifest", "requirements", "files", "readme", "release")  # core.rules.CHECKERS

# ---------------------------------------------------------------------------
# schemas
# ---------------------------------------------------------------------------

_STR_OR_NULL = {"type": ["string", "null"]}
_INT_OR_NULL = {"type": ["integer", "null"]}
PAGE_KEYS = ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"]

ISSUE_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "required": ["severity", "code", "field", "line", "message"],
    "properties": {
        "severity": {"enum": list(SEVERITIES)},
        "code": _STR_OR_NULL,
        "field": {"type": "string"},
        "line": {"type": ["integer", "null"], "minimum": 1},
        "message": {"type": "string"},
    },
}


def _page_schema(item: Dict[str, Any]) -> Dict[str, Any]:
    return {"type": "object", "required": PAGE_KEYS, "properties": {"items": {"type": "array", "items": item}}}


ISSUES_PAGE = _page_schema(ISSUE_SCHEMA)

COUNTS_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "required": list(SEVERITIES),
    "properties": {severity: {"type": "integer", "minimum": 0} for severity in SEVERITIES},
}

VERDICT_PROPERTIES: Dict[str, Any] = {
    "verdict": {"enum": ["pass", "fail"]},
    "counts": COUNTS_SCHEMA,
    "summary": {"type": "string"},
    "warnings_as_errors": {"type": "boolean"},
    "issues": ISSUES_PAGE,
}
VERDICT_KEYS = ["verdict", "counts", "summary", "warnings_as_errors", "issues"]

MANIFEST_FACTS: Dict[str, Any] = {
    "type": "object",
    "required": [
        "parsed", "is_object", "legacy_nesting", "byte_order_mark", "duplicate_keys", "name", "version", "author",
        "license_name", "minimum_build", "maximum_build", "displayed_text",
    ],
    "properties": {
        "parsed": {"type": "boolean"},
        "is_object": {"type": "boolean"},
        "legacy_nesting": {"type": "boolean"},
        "byte_order_mark": {"type": "boolean"},
        "duplicate_keys": {"type": "array", "maxItems": MAX_DUPLICATE_REPORTS, "items": {"type": "string"}},
        "name": _STR_OR_NULL,
        "version": _STR_OR_NULL,
        "author": _STR_OR_NULL,
        "license_name": _STR_OR_NULL,
        "minimum_build": _INT_OR_NULL,
        "maximum_build": _INT_OR_NULL,
        "displayed_text": {"enum": [None, "longdescription", "readme"]},
    },
}

LINT_DATA_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "required": VERDICT_KEYS + ["manifest", "files", "running_build"],
    "properties": dict(
        VERDICT_PROPERTIES,
        manifest=MANIFEST_FACTS,
        files={
            "type": "object",
            "required": ["license", "readme", "requirements"],
            "properties": {key: {"type": "boolean"} for key in ("license", "readme", "requirements")},
        },
        running_build=_INT_OR_NULL,
    ),
}

HEADING_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "required": ["level", "text", "line", "style"],
    "properties": {
        "level": {"type": "integer", "minimum": 1, "maximum": 6},
        "text": {"type": "string"},
        "line": {"type": "integer", "minimum": 1},
        "style": {"enum": ["atx", "setext", "html"]},
    },
}

README_DATA_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "required": VERDICT_KEYS + ["file_name", "displayed", "structure"],
    "properties": dict(
        VERDICT_PROPERTIES,
        file_name={"type": "string"},
        displayed={"type": "boolean"},
        structure={
            "type": "object",
            "required": [
                "characters", "lines", "heading_count", "headings", "first_heading", "has_usage_section",
                "has_license_section", "image_count", "link_count",
            ],
            "properties": {
                "characters": {"type": "integer", "minimum": 0},
                "lines": {"type": "integer", "minimum": 0},
                "heading_count": {"type": "integer", "minimum": 0},
                "headings": {"type": "array", "maxItems": MAX_LISTED, "items": HEADING_SCHEMA},
                "first_heading": _STR_OR_NULL,
                "has_usage_section": {"type": "boolean"},
                "has_license_section": {"type": "boolean"},
                "image_count": {"type": "integer", "minimum": 0},
                "link_count": {"type": "integer", "minimum": 0},
            },
        },
    ),
}

REQUIREMENT_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "required": ["name", "normalized_name", "extras", "specifiers", "url", "marker", "line"],
    "properties": {
        "name": {"type": "string"},
        "normalized_name": {"type": "string"},
        "extras": {"type": "array", "items": {"type": "string"}},
        "specifiers": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["operator", "version"],
                "properties": {"operator": {"type": "string"}, "version": {"type": "string"}},
            },
        },
        "url": _STR_OR_NULL,
        "marker": _STR_OR_NULL,
        "line": {"type": "integer", "minimum": 1},
    },
}

REQUIREMENTS_DATA_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "required": VERDICT_KEYS + ["requirement_count", "requirements", "compared_with_dependencies_pip"],
    "properties": dict(
        VERDICT_PROPERTIES,
        requirement_count={"type": "integer", "minimum": 0},
        requirements={"type": "array", "maxItems": MAX_LISTED, "items": REQUIREMENT_SCHEMA},
        compared_with_dependencies_pip={"type": "boolean"},
    ),
}

LICENSE_DATA_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "required": ["license_name", "spdx_syntax_valid", "family", "family_label", "version", "text_compared", "issues"],
    "properties": {
        "license_name": {"type": "string"},
        "spdx_syntax_valid": {
            "type": "boolean",
            "description": "Whether license.name has the form of an SPDX license expression (core.spdx). Syntax only: "
            "no SPDX License List is consulted, so an unknown or deprecated identifier of valid form is true.",
        },
        "family": _STR_OR_NULL,
        "family_label": _STR_OR_NULL,
        "version": _STR_OR_NULL,
        "text_compared": {"type": "boolean"},
        "issues": {"type": "array", "maxItems": 8, "items": ISSUE_SCHEMA},
    },
}

VERSION_DATA_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "required": [
        "version", "status", "problem", "normalized", "release_refusal", "releasable", "server_version",
        "tag_candidates", "core_version", "core_build",
    ],
    "properties": {
        "version": {"type": "string"},
        "status": {"enum": ["ok", "loose", "invalid"]},
        "problem": _STR_OR_NULL,
        "normalized": _STR_OR_NULL,
        "release_refusal": _STR_OR_NULL,
        "releasable": {"type": "boolean"},
        "server_version": _STR_OR_NULL,
        "tag_candidates": {"type": "array", "maxItems": 2, "items": {"type": "string"}},
        "core_version": _STR_OR_NULL,
        "core_build": _INT_OR_NULL,
    },
}

RULE_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "required": ["code", "severity", "checker", "summary"],
    "properties": {
        "code": {"type": "string"},
        "severity": {"enum": list(SEVERITIES)},
        "checker": {"enum": list(CHECKERS)},
        "summary": {"type": "string"},
    },
}

RULES_DATA_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "required": ["rules", "checkers"],
    "properties": {
        "rules": _page_schema(RULE_SCHEMA),
        "checkers": {"type": "array", "items": {"enum": list(CHECKERS)}},
    },
}


def _text_schema(description: str, max_chars: int, *, nullable: bool = True) -> Dict[str, Any]:
    return {"type": ["string", "null"] if nullable else "string", "maxLength": max_chars, "description": description}


def _role_path_schema(role: str) -> Dict[str, Any]:
    schema = dict(PATH_SCHEMA)
    schema["description"] = (
        f"Absolute path of the plugin's {role} (read, never executed; must lie inside BN_ORCH_ALLOWED_ROOTS). "
        f"Omit it when the plugin has no {role}: the checks then treat the file as missing, as the plugin does."
    )
    return schema


STRICT_SCHEMA = {
    "type": "boolean",
    "default": False,
    "description": "Treat warnings as failures in the verdict (the plugin's Treat Warnings as Errors setting).",
}
RUNNING_BUILD_SCHEMA = {
    "type": "integer",
    "minimum": 1,
    "maximum": MAX_BUILD,
    "description": "Build number of the Binary Ninja the plugin should run on (for example 10601); enables the "
    "minimum/maximum build compatibility warnings. Omit to skip them.",
}
ISSUE_OFFSET = offset_schema("Index of the first finding to return (findings are ordered errors first).")
ISSUE_LIMIT = limit_schema(100, 1000, "Most findings to return (default 100).")

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _clean(text: Any, limit: Optional[int] = None) -> str:
    """A core string as JSON-safe text (lone surrogates replaced), optionally clipped."""
    value = str(text)
    if limit is not None and len(value) > limit:
        value = value[:limit]
    return value.encode("utf-8", "replace").decode("utf-8")


def _safe_int(value: Any) -> Optional[int]:
    if type(value) is int and 0 <= value <= MAX_SAFE_INTEGER:
        return value
    return None


def _issue_dict(issue: Any) -> Dict[str, Any]:
    return {
        "severity": issue.severity,
        "code": _clean(issue.code) if issue.code else None,
        "field": _clean(issue.field),
        "line": issue.line,
        "message": _clean(issue.message),
    }


def _verdict(args: Dict[str, Any], ctx: CallContext, found: Sequence[Any]) -> Dict[str, Any]:
    """The verdict fields shared by the lint tools, the findings ordered and paginated as the plugin's report."""
    report = ctx.import_core(PLUGIN_ID, PACKAGE, "report")
    issues_module = ctx.import_core(PLUGIN_ID, PACKAGE, "issues")
    strict = args["warnings_as_errors"]
    found = list(found)
    for issue in found:
        if issue.code == "issues-truncated":
            ctx.mark_truncated(f"the plugin lists at most {issues_module.MAX_ISSUES} findings: {issue.message}")
    ordered = [_issue_dict(issue) for issue in report.ordered(found)]
    return {
        "verdict": report.verdict(found, warnings_as_errors=strict).lower(),
        "counts": issues_module.counts(found),
        "summary": report.summary_line(found),
        "warnings_as_errors": strict,
        "issues": ctx.page(ordered, args["offset"], args["limit"]),
    }


def _parse_manifest(ctx: CallContext, source: Any, found: List[Any]) -> Tuple[bool, Any, Dict[str, int], Dict[str, Any]]:
    """Parse plugin.json text or bytes the way ``core.repo`` does: ``(parsed, value, key lines, parse facts)``.

    JSON errors, a byte order mark and duplicate keys become findings (rules ``manifest-invalid-json``,
    ``manifest-bom``, ``manifest-duplicate-key``), exactly as the Lint Plugin Folder command reports them.
    """
    jsonsafe = ctx.import_core(PLUGIN_ID, PACKAGE, "jsonsafe")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    issues_module = ctx.import_core(PLUGIN_ID, PACKAGE, "issues")
    textutil = ctx.import_core(PLUGIN_ID, PACKAGE, "textutil")
    values = ctx.import_core(PLUGIN_ID, PACKAGE, "values")
    Issue = issues_module.Issue
    text = source if isinstance(source, str) else textutil.decode_text(source).text
    if text.startswith("\ufeff"):
        text = text[1:]
    facts: Dict[str, Any] = {"byte_order_mark": False, "duplicate_keys": []}
    try:
        parsed = jsonsafe.loads(source)
    except errors.ParseError as exc:
        hint = ""
        comma = jsonsafe.trailing_comma_line(text)
        if comma is not None:
            hint = f"; line {comma} has a trailing comma before }} or ], which JSON does not allow"
        found.append(
            Issue(MANIFEST, f"plugin.json is not valid JSON: {exc.message}{hint}", "error", "manifest-invalid-json",
                  exc.line)
        )
        return False, None, {}, facts
    if parsed.had_bom:
        facts["byte_order_mark"] = True
        found.append(
            Issue(MANIFEST, "plugin.json starts with a UTF-8 byte order mark, which some JSON parsers reject", "warning",
                  "manifest-bom")
        )
    duplicates = list(parsed.duplicate_keys[:MAX_DUPLICATE_REPORTS])
    facts["duplicate_keys"] = [_clean(key, MAX_FACT_CHARS) for key in duplicates]
    for key in duplicates:
        found.append(
            Issue(
                MANIFEST,
                f"the key {values.quote(key)} appears more than once in one object; JSON parsers disagree on "
                "which value wins",
                "error",
                "manifest-duplicate-key",
            )
        )
    return True, parsed.value, jsonsafe.key_lines(text), facts


def _manifest_facts(linter: Any, parsed: bool, value: Any, facts: Dict[str, Any]) -> Dict[str, Any]:
    legacy = type(value) is dict and type(value.get("plugin")) is dict
    inner = value.get("plugin") if legacy else value
    if type(inner) is not dict:
        inner = {}

    def text(mapping: Any, key: str) -> Optional[str]:
        item = mapping.get(key) if type(mapping) is dict else None
        return _clean(item, MAX_FACT_CHARS) if type(item) is str else None

    minimum_key = "minimumbinaryninjaversion" if "minimumbinaryninjaversion" in inner else "minimumBinaryNinjaVersion"
    displayed = None
    if type(value) is dict:
        displayed = "longdescription" if linter.displayed_text(inner) == "longdescription" else "readme"
    return {
        "parsed": parsed,
        "is_object": type(value) is dict,
        "legacy_nesting": legacy,
        "byte_order_mark": facts["byte_order_mark"],
        "duplicate_keys": facts["duplicate_keys"],
        "name": text(inner, "name"),
        "version": text(inner, "version"),
        "author": text(inner, "author"),
        "license_name": text(inner.get("license"), "name"),
        "minimum_build": _safe_int(inner.get(minimum_key)),
        "maximum_build": _safe_int(inner.get("maximumbinaryninjaversion")),
        "displayed_text": displayed,
    }


def _lint(
    args: Dict[str, Any],
    ctx: CallContext,
    manifest_state: Tuple[bool, Any, Dict[str, int], Dict[str, Any]],
    license_text: Optional[str],
    readme_text: Optional[str],
    requirements_text: Optional[str],
    found: List[Any],
) -> Dict[str, Any]:
    """Lint one plugin's files with ``core.repo.lint_manifest_files``, as ``core.repo.lint_folder`` does.

    ``manifest_state`` is :func:`_parse_manifest`'s result; ``found`` holds the findings met while reading,
    in the plugin's order (plugin.json, then LICENSE, README.md and requirements.txt).
    """
    repo = ctx.import_core(PLUGIN_ID, PACKAGE, "repo")
    linter = ctx.import_core(PLUGIN_ID, PACKAGE, "linter")
    issues_module = ctx.import_core(PLUGIN_ID, PACKAGE, "issues")
    running_build = args.get("running_build")
    parsed, value, lines, facts = manifest_state
    files = repo.RepoFiles(
        "",
        value,
        license_text,
        LICENSE if license_text is not None else None,
        readme_text,
        README if readme_text is not None else None,
        tuple(found),
        requirements_text,
        REQUIREMENTS if requirements_text is not None else None,
        lines,
    )
    linted = list(files.issues)
    if parsed and value is None:
        # A plugin.json holding the JSON value null: repo.lint_manifest_files treats a None manifest as "not
        # loaded" and reports nothing, so ask the linter itself, which reports manifest-not-object.
        linted.extend(linter.lint_manifest(value, license_text, readme_text, running_build=running_build,
                                           requirements_text=requirements_text))
    else:
        linted.extend(repo.lint_manifest_files(files, running_build=running_build))
    ctx.check()
    result = issues_module.cap(issues_module.dedupe(linted))
    data = _verdict(args, ctx, result)
    data["manifest"] = _manifest_facts(linter, parsed, value, facts)
    data["files"] = {
        "license": license_text is not None,
        "readme": readme_text is not None,
        "requirements": requirements_text is not None,
    }
    data["running_build"] = running_build
    return data


# ---------------------------------------------------------------------------
# plugin-devkit.lint_manifest_file (raw_bytes)
# ---------------------------------------------------------------------------


def _refuse_executable(binary: Any, role: str) -> None:
    if binary.format in EXECUTABLE_FORMATS:
        raise UnsupportedBinaryError(
            f"{binary.name} is a {binary.format} executable, not the plugin's {role}; pass the text file itself",
            details={"format": binary.format, "role": role},
        )


def _decode_companion(ctx: CallContext, data: bytes, entry: str, limit: int, code: str, found: List[Any]) -> Optional[str]:
    """Decode LICENSE/README.md/requirements.txt bytes like ``core.repo`` (its ``_read_text``) does."""
    issues_module = ctx.import_core(PLUGIN_ID, PACKAGE, "issues")
    textutil = ctx.import_core(PLUGIN_ID, PACKAGE, "textutil")
    Issue = issues_module.Issue
    if len(data) > limit:
        found.append(Issue(entry, f"{entry} is larger than {limit} bytes", "error", "file-too-large"))
        return None
    decoded = textutil.decode_text(data)
    if decoded.encoding in ("utf-16", "utf-32"):
        found.append(Issue(entry, f"{entry} is {decoded.encoding.upper()} encoded; save it as UTF-8", "warning", code))
    elif decoded.error_offset is not None:
        found.append(
            Issue(entry, f"{entry} is not valid UTF-8 (first bad byte at offset {decoded.error_offset})", "warning", code)
        )
    elif decoded.encoding == "utf-8-sig" and code != "file-encoding":
        found.append(
            Issue(entry, f"{entry} starts with a UTF-8 byte order mark; save it as UTF-8 without one", "warning", code)
        )
    return decoded.text


def _lint_manifest_file(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    manifest_file = ctx.binary
    _refuse_executable(manifest_file, MANIFEST)
    issues_module = ctx.import_core(PLUGIN_ID, PACKAGE, "issues")
    found: List[Any] = []
    if manifest_file.size > MAX_MANIFEST_BYTES:  # the plugin does not read it at all: the file finding is all
        found.append(issues_module.Issue(MANIFEST, f"{MANIFEST} is larger than {MAX_MANIFEST_BYTES} bytes", "error",
                                         "file-too-large"))
        manifest_state: Tuple[bool, Any, Dict[str, int], Dict[str, Any]] = (
            False, None, {}, {"byte_order_mark": False, "duplicate_keys": []})
    else:
        manifest_state = _parse_manifest(ctx, manifest_file.data, found)
    ctx.check()
    texts: Dict[str, Optional[str]] = {}
    for argument, entry, limit, code in (
        ("license_path", LICENSE, MAX_LICENSE_BYTES, "file-encoding"),
        ("readme_path", README, MAX_README_BYTES, "file-encoding"),
        ("requirements_path", REQUIREMENTS, MAX_REQUIREMENTS_BYTES, "requirements-encoding"),
    ):
        texts[entry] = None
        if argument in args:
            companion = ctx.load(args[argument])
            _refuse_executable(companion, entry)
            texts[entry] = _decode_companion(ctx, companion.data, entry, limit, code, found)
    return _lint(args, ctx, manifest_state, texts[LICENSE], texts[README], texts[REQUIREMENTS], found)


# ---------------------------------------------------------------------------
# plugin-devkit.lint_manifest (none)
# ---------------------------------------------------------------------------


def _lint_manifest(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    found: List[Any] = []
    manifest_state = _parse_manifest(ctx, args["manifest_text"], found)
    ctx.check()
    return _lint(args, ctx, manifest_state, args.get("license_text"), args.get("readme_text"),
                 args.get("requirements_text"), found)


# ---------------------------------------------------------------------------
# plugin-devkit.lint_readme (none)
# ---------------------------------------------------------------------------


def _lint_readme(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    readme_checker = ctx.import_core(PLUGIN_ID, PACKAGE, "readme_checker")
    markdown = ctx.import_core(PLUGIN_ID, PACKAGE, "markdown")
    textutil = ctx.import_core(PLUGIN_ID, PACKAGE, "textutil")
    text = args["readme_text"]
    field = args["file_name"]
    if not field.strip():
        raise InputError("file_name must not be blank")
    found = readme_checker.check_readme(text, field=field, displayed=args["displayed"])
    ctx.check()
    document = markdown.parse(text)
    headings = markdown.find_headings(document)
    ctx.check()
    images = markdown.find_images(document)
    links = markdown.find_links(document)
    ctx.check()
    if len(headings) > MAX_LISTED:
        ctx.mark_truncated(f"structure.headings lists the first {MAX_LISTED} of {len(headings)} headings")
    max_chars = getattr(markdown, "MAX_CHARS", None)
    if type(max_chars) is int and len(text) > max_chars:
        ctx.mark_truncated(
            f"the README has {len(text)} characters; the plugin checks and the structure cover the first {max_chars}"
        )
    for what, found_items, cap_name in (
        ("heading_count", headings, "MAX_HEADINGS"),
        ("image_count", images, "MAX_IMAGES"),
        ("link_count", links, "MAX_LINKS"),
    ):
        cap = getattr(markdown, cap_name, None)
        if type(cap) is int and len(found_items) >= cap:
            ctx.mark_truncated(f"structure.{what} is a lower bound: the plugin stops counting at {cap}")
    data = _verdict(args, ctx, found)
    data["file_name"] = _clean(field)
    data["displayed"] = args["displayed"]
    data["structure"] = {
        "characters": len(text),
        "lines": len(textutil.split_lines(text)) if text else 0,
        "heading_count": len(headings),
        "headings": [
            {"level": heading.level, "text": _clean(heading.text, MAX_FACT_CHARS), "line": heading.line,
             "style": heading.style}
            for heading in headings[:MAX_LISTED]
        ],
        "first_heading": _clean(headings[0].text, MAX_FACT_CHARS) if headings else None,
        "has_usage_section": readme_checker.has_section(document, readme_checker.USAGE_KEYWORDS),
        "has_license_section": readme_checker.has_section(document, readme_checker.LICENSE_KEYWORDS),
        "image_count": len(images),
        "link_count": len(links),
    }
    return data


# ---------------------------------------------------------------------------
# plugin-devkit.lint_requirements (none)
# ---------------------------------------------------------------------------


def _lint_requirements(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    requirements = ctx.import_core(PLUGIN_ID, PACKAGE, "requirements")
    text = args["requirements_text"]
    pip = args.get("dependencies_pip")
    manifest: Dict[str, Any] = {"dependencies": {"pip": list(pip)}} if pip is not None else {}
    found = requirements.requirements_issues(manifest, text)
    ctx.check()
    parsed = requirements.parse_requirements(text)
    ctx.check()
    listed = parsed.requirements
    data = _verdict(args, ctx, found)
    data["requirement_count"] = len(listed)
    data["requirements"] = _listed_requirements(ctx, listed)
    data["compared_with_dependencies_pip"] = pip is not None
    return data


def _clip_fact(text: Any, clipped: List[str], what: str) -> str:
    value = str(text)
    if len(value) > MAX_FACT_CHARS:
        clipped.append(what)
    return _clean(value, MAX_FACT_CHARS)


def _listed_requirements(ctx: CallContext, listed: Sequence[Any]) -> List[Dict[str, Any]]:
    """The parsed requirements as data, bounded in count, per-item size and total JSON size (each cut is flagged)."""
    out: List[Dict[str, Any]] = []
    clipped: List[str] = []
    cap = max(1024, min(MAX_LISTED_BYTES, int(ctx.config.max_response_bytes * LISTED_SHARE)))
    budget = cap
    for item in listed[:MAX_LISTED]:
        extras = list(item.extras)
        specifiers = list(item.specifiers)
        if len(extras) > MAX_REQUIREMENT_PARTS or len(specifiers) > MAX_REQUIREMENT_PARTS:
            clipped.append("extras/specifiers")
        entry = {
            "name": _clip_fact(item.name, clipped, "name"),
            "normalized_name": _clip_fact(item.key, clipped, "name"),
            "extras": [_clip_fact(extra, clipped, "extra") for extra in extras[:MAX_REQUIREMENT_PARTS]],
            "specifiers": [
                {"operator": _clip_fact(operator, clipped, "specifier"), "version": _clip_fact(version, clipped, "specifier")}
                for operator, version in specifiers[:MAX_REQUIREMENT_PARTS]
            ],
            "url": _clip_fact(item.url, clipped, "url") if item.url else None,
            "marker": _clip_fact(item.marker, clipped, "marker") if item.marker else None,
            "line": item.line,
        }
        # UTF-8 bytes, as the envelope measures the response (a non-ASCII character takes up to 4 bytes).
        size = len(json.dumps(entry, ensure_ascii=False).encode("utf-8", "surrogatepass"))
        if size > budget:
            ctx.mark_truncated(
                f"requirements lists the first {len(out)} of {len(listed)} parsed requirements: the listing is capped "
                f"at {cap} bytes (requirement_count and the findings cover them all)"
            )
            break
        budget -= size
        out.append(entry)
    else:
        if len(listed) > MAX_LISTED:
            ctx.mark_truncated(f"requirements lists the first {MAX_LISTED} of {len(listed)} parsed requirements")
    if clipped:
        kinds = ", ".join(sorted(set(clipped)))
        ctx.mark_truncated(
            f"some listed requirements were shortened ({kinds}): at most {MAX_REQUIREMENT_PARTS} extras and "
            f"specifiers each and {MAX_FACT_CHARS} characters per value"
        )
    return out


# ---------------------------------------------------------------------------
# plugin-devkit.identify_license (none)
# ---------------------------------------------------------------------------


def _identify_license(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    """The plugin's license.name checks: family and version, SPDX expression form, LICENSE text agreement.

    ``spdx_syntax_valid`` is the core's form check on the stripped name, the same test ``license_name_issues``
    applies before it reports ``license-name-not-spdx``; it says nothing about whether an identifier is on the
    SPDX License List, which the plugin does not bundle.
    """
    licenses = ctx.import_core(PLUGIN_ID, PACKAGE, "licenses")
    name = args["license_name"]
    if not name.strip():
        raise InputError("license_name is blank; pass the license.name value of plugin.json, for example MIT")
    license_text = args.get("license_text")
    parsed = licenses.parse_license_name(name)
    found = licenses.license_name_issues(name, license_text)
    return {
        "license_name": _clean(name),
        "spdx_syntax_valid": licenses.is_spdx_expression(name.strip()),
        "family": parsed.family if parsed is not None else None,
        "family_label": parsed.label if parsed is not None else None,
        "version": (parsed.version or None) if parsed is not None else None,
        "text_compared": license_text is not None and parsed is not None,
        "issues": [_issue_dict(issue) for issue in found],
    }


# ---------------------------------------------------------------------------
# plugin-devkit.verify_version (none)
# ---------------------------------------------------------------------------


def _dotted(parts: Optional[Tuple[int, int, int]]) -> Optional[str]:
    return None if parts is None else ".".join(str(part) for part in parts)


def _verify_version(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    versions = ctx.import_core(PLUGIN_ID, PACKAGE, "versions")
    values = ctx.import_core(PLUGIN_ID, PACKAGE, "values")
    version = args["version"]
    check = versions.check_version(version)
    normalized = _dotted(versions.parse_version(version)) if check.status == "ok" else None
    refusal = versions.release_refusal(version)
    warnings: List[str] = []
    core_version = args.get("core_version")
    core_build = None
    if core_version is not None:
        core_build = _safe_int(versions.parse_core_version(core_version))
        if core_build is None:
            warnings.append(f"core_version {values.quote(core_version)} holds no Binary Ninja build number")
    return ToolResult(
        {
            "version": _clean(version),
            "status": check.status,
            "problem": _clean(check.message) if check.message else None,
            "normalized": normalized,
            "release_refusal": _clean(refusal) if refusal else None,
            "releasable": check.status == "ok" and refusal is None,
            "server_version": _dotted(versions.server_version(version)),
            "tag_candidates": list(versions.tag_candidates(version)) if check.status == "ok" else [],
            "core_version": _clean(core_version) if core_version is not None else None,
            "core_build": core_build,
        },
        warnings=warnings,
    )


# ---------------------------------------------------------------------------
# plugin-devkit.list_rules (none)
# ---------------------------------------------------------------------------


def _list_rules(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    rules = ctx.import_core(PLUGIN_ID, PACKAGE, "rules")
    values = ctx.import_core(PLUGIN_ID, PACKAGE, "values")
    selected = []
    for rule in rules.RULES:
        if "checker" in args and rule.checker != args["checker"]:
            continue
        if "severity" in args and rule.severity != args["severity"]:
            continue
        if "code" in args and rule.code != args["code"]:
            continue
        selected.append({"code": rule.code, "severity": rule.severity, "checker": rule.checker, "summary": rule.summary})
    warnings = []
    if "code" in args and not selected:
        warnings.append(f"no rule matches the code {values.quote(args['code'])} with the selected filters")
    return ToolResult(
        {"rules": ctx.page(selected, args["offset"], args["limit"]), "checkers": list(rules.CHECKERS)},
        warnings=warnings,
    )


# ---------------------------------------------------------------------------
# tool specifications
# ---------------------------------------------------------------------------

_LINT_OUTPUT = (
    "Returns a pass/fail verdict, counts per severity, facts read from the manifest (name, version, author, "
    "license name, build range, which text the Extension Manager displays) and the findings, errors first, each "
    "with severity, rule code, field, line and message (rule codes: plugin-devkit.list_rules)."
)

TOOLS = [
    define_tool(
        name="plugin-devkit.lint_manifest_file",
        title="Lint a Binary Ninja plugin's plugin.json file",
        description=(
            "Lint a Binary Ninja plugin's plugin.json file, with its LICENSE, README.md and requirements.txt files "
            "when given, against the Extension Manager and release-action rules, exactly like Author Devkit's Lint "
            "Plugin Folder command: required keys and JSON types, length limits, allowed values, version format, "
            "build range, license.text against LICENSE, displayed README image and link URLs, requirements.txt "
            "against dependencies.pip, encodings, BOMs and duplicate keys. " + _LINT_OUTPUT
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA, description=(
                    "Absolute path of the plugin's plugin.json (read, never executed; must lie inside "
                    "BN_ORCH_ALLOWED_ROOTS)."
                )),
                "license_path": _role_path_schema("LICENSE file"),
                "readme_path": _role_path_schema("README.md"),
                "requirements_path": _role_path_schema("requirements.txt"),
                "running_build": RUNNING_BUILD_SCHEMA,
                "warnings_as_errors": STRICT_SCHEMA,
                "offset": ISSUE_OFFSET,
                "limit": ISSUE_LIMIT,
            },
            ["path"],
        ),
        impl=_lint_manifest_file,
        data_schema=LINT_DATA_SCHEMA,
    ),
    define_tool(
        name="plugin-devkit.lint_manifest",
        title="Lint plugin.json text of a Binary Ninja plugin",
        description=(
            "Lint the text of a Binary Ninja plugin's plugin.json, with the texts of its LICENSE, README.md and "
            "requirements.txt when given, with the same checks as Author Devkit's Lint Plugin Folder command. "
            "A text left out (or null) means the plugin has no such file, which the checks report where it matters. "
            + _LINT_OUTPUT
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "manifest_text": _text_schema("The complete plugin.json text.", MAX_MANIFEST_BYTES, nullable=False),
                "license_text": _text_schema("The LICENSE file text; null or omitted when there is none.",
                                             MAX_LICENSE_BYTES),
                "readme_text": _text_schema("The README.md text; null or omitted when there is none.", MAX_README_BYTES),
                "requirements_text": _text_schema("The requirements.txt text; null or omitted when there is none.",
                                                  MAX_REQUIREMENTS_BYTES),
                "running_build": RUNNING_BUILD_SCHEMA,
                "warnings_as_errors": STRICT_SCHEMA,
                "offset": ISSUE_OFFSET,
                "limit": ISSUE_LIMIT,
            },
            ["manifest_text"],
        ),
        impl=_lint_manifest,
        data_schema=LINT_DATA_SCHEMA,
    ),
    define_tool(
        name="plugin-devkit.lint_readme",
        title="Lint a Binary Ninja plugin's README",
        description=(
            "Check README text the way the Binary Ninja Extension Manager shows it, like Author Devkit's Check "
            "README command: a heading without \"Binary Ninja\", usage and license sections, and (when displayed) "
            "absolute, non-GIF image URLs and absolute link URLs. Returns a pass/fail verdict, counts, the "
            "document structure (headings, usage/license sections, image and link counts) and the findings."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "readme_text": _text_schema("The README Markdown text.", MAX_README_BYTES, nullable=False),
                "file_name": {"type": "string", "minLength": 1, "maxLength": 255, "default": README,
                              "description": "File name the findings refer to (default README.md)."},
                "displayed": {"type": "boolean", "default": True, "description": (
                    "Whether the Extension Manager displays this README (true unless plugin.json's longdescription "
                    "has 100 or more characters); false checks the structure only, not image and link URLs."
                )},
                "warnings_as_errors": STRICT_SCHEMA,
                "offset": ISSUE_OFFSET,
                "limit": ISSUE_LIMIT,
            },
            ["readme_text"],
        ),
        impl=_lint_readme,
        data_schema=README_DATA_SCHEMA,
    ),
    define_tool(
        name="plugin-devkit.lint_requirements",
        title="Lint a Binary Ninja plugin's requirements.txt",
        description=(
            "Parse requirements.txt text as pip and PEP 508 read it and report what the Binary Ninja Extension "
            "Manager cannot install: invalid lines, pip options, local paths and VCS URLs, binaryninja listed as a "
            "dependency, and disagreement with plugin.json's dependencies.pip when given. Returns a pass/fail "
            "verdict, counts, the parsed requirements (name, extras, specifiers, URL, marker, line) and the findings."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "requirements_text": _text_schema("The requirements.txt text.", MAX_REQUIREMENTS_BYTES, nullable=False),
                "dependencies_pip": {
                    "type": "array",
                    "maxItems": MAX_REQUIREMENTS,
                    "items": {"type": "string", "maxLength": 8192},
                    "description": "plugin.json's dependencies.pip list, to compare with requirements.txt; omit to "
                    "skip the comparison.",
                },
                "warnings_as_errors": STRICT_SCHEMA,
                "offset": ISSUE_OFFSET,
                "limit": ISSUE_LIMIT,
            },
            ["requirements_text"],
        ),
        impl=_lint_requirements,
        data_schema=REQUIREMENTS_DATA_SCHEMA,
    ),
    define_tool(
        name="plugin-devkit.identify_license",
        title="Identify the license a license name refers to",
        description=(
            "Identify the license family and version a plugin.json license.name names, check whether it is written "
            "in the form of an SPDX license expression (such as MIT or MIT OR Apache-2.0; syntax only: no SPDX "
            "License List is consulted, so an unknown or deprecated identifier of valid form is not detected), and, "
            "when the LICENSE text is given, whether that text is the license the name claims. Returns the family, "
            "version, whether the SPDX syntax is valid and the findings, which suggest the SPDX id of a recognized "
            "family and version."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "license_name": {"type": "string", "minLength": 1, "maxLength": MAX_LICENSE_NAME,
                                 "description": "The license.name value, for example MIT or GPL v3."},
                "license_text": _text_schema("The LICENSE file text to compare with the name; omit to skip.",
                                             MAX_LICENSE_BYTES),
            },
            ["license_name"],
        ),
        impl=_identify_license,
        data_schema=LICENSE_DATA_SCHEMA,
    ),
    define_tool(
        name="plugin-devkit.verify_version",
        title="Verify a plugin version string",
        description=(
            "Verify a plugin.json version as the manifest linter and the official release pipeline judge it: "
            "strict MAJOR.MINOR[.PATCH] form, why a loose form is wrong, whether the Extension Manager server can "
            "parse and store it, and the release tag names that match it. Optionally extracts the build number "
            "from a Binary Ninja version string such as 5.0.7290-stable."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "version": {"type": "string", "maxLength": 1024, "description": "The plugin.json version value."},
                "core_version": {"type": "string", "maxLength": 256, "description": (
                    "A Binary Ninja version string (binaryninja.core_version(), for example 4.2.6455) to read the "
                    "build number from; omit to skip."
                )},
            },
            ["version"],
        ),
        impl=_verify_version,
        data_schema=VERSION_DATA_SCHEMA,
    ),
    define_tool(
        name="plugin-devkit.list_rules",
        title="List the plugin lint rules",
        description=(
            "List the rule codes Author Devkit's checks report (plugin.json, requirements.txt, files, README, "
            "release readiness), each with its fixed severity, checker and a one-line summary; filter by checker, "
            "severity or exact code."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "checker": {"enum": list(CHECKERS), "description": "Only rules of this checker."},
                "severity": {"enum": list(SEVERITIES), "description": "Only rules of this severity."},
                "code": {"type": "string", "minLength": 1, "maxLength": 128,
                         "description": "Only the rule with this exact code, for example missing-key."},
                "offset": offset_schema("Index of the first rule to return."),
                "limit": limit_schema(200, 1000, "Most rules to return (default 200)."),
            },
        ),
        impl=_list_rules,
        data_schema=RULES_DATA_SCHEMA,
    ),
]
