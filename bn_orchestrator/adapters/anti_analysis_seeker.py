"""Adapter for the anti-analysis-seeker plugin (Anti-Analysis Seeker).

The plugin's core (``anti_analysis.core``) matches a rule set of anti-debug, anti-VM and anti-sandbox
checks against a neutral ``BinarySnapshot``: code regions (byte patterns), strings (artifact strings),
API references (API names) and instruction immediates (constants in context).  Inside Binary Ninja,
``bn_adapter.build_snapshot`` fills that snapshot from the view; this adapter fills it from what the
orchestrator actually has:

* ``anti-analysis-seeker.scan`` (``raw_bytes``) -- the core's raw-buffer mode: exactly what
  ``scanner.scan_buffer`` builds (one region holding the whole file, strings extracted by the core,
  identifier-like strings as ``string`` API references, no immediates), run through ``scanner.scan``
  so that the scan can be cancelled.  Offsets are file offsets.
* ``anti-analysis-seeker.scan_bn_analysis`` (``bn_analysis``) -- the snapshot the Binary Ninja adapter
  builds, from Binary Ninja data the caller supplies: code bytes of executable segments, Binary
  Ninja's strings, import and function symbols, code references to them (call sites), and disassembly
  lines whose operands become the immediates of CONSTANT rules (the text is split into the core's
  ``(kind, text, value)`` token form, as ``bn_adapter.convert_tokens`` does for Binary Ninja tokens).
  Nothing is ever disassembled or derived from bytes here.
* ``anti-analysis-seeker.list_rules`` (``none``) -- the rule set (built-in rules, optionally merged
  with or replaced by a caller-supplied rules document, as the plugin's custom rules file is).

Core API used: ``rules.RuleSet`` (``builtin``, ``from_json``, ``merged``, ``filter``, ``api_names``,
``by_type``), ``scanner.scan``, ``scanner.ScanOptions``, ``matchers.extract_strings``,
``matchers.api_refs_from_strings``, ``models.CodeRegion``/``StringRef``/``ApiRef``/``BinarySnapshot``,
``disasm.parse_instruction_tokens``, ``names.normalize_api_name`` and the exceptions
``errors.ParseError`` and ``errors.ScanCancelled``.  The core's module-level caches (the built-in rule
set, compiled hex patterns, string regexes) are idempotent, so calls need no lock.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..errors import InputError, LimitExceededError, UnsupportedBinaryError, clip_text
from .base import (
    BN_ANALYSIS,
    MAX_ADDRESS,
    NONE,
    PATH_SCHEMA,
    RAW_BYTES,
    CallContext,
    ToolResult,
    address_schema,
    define_tool,
    hex_address,
    hex_bytes_schema,
    limit_schema,
    object_schema,
    offset_schema,
    parse_address,
    parse_hex_bytes,
)

PLUGIN_ID = "anti-analysis-seeker"
PACKAGE = "anti_analysis"

MAX_RULES = 1024  # anti_analysis.core.rules.MAX_RULES: a rule set never holds more
MAX_RULES_JSON_CHARS = 1 << 20  # anti_analysis.core.rules.MAX_RULES_JSON_BYTES
DEFAULT_MAX_PER_RULE = 200  # anti_analysis.core.scanner.DEFAULT_MAX_PER_RULE
DEFAULT_MAX_DETECTIONS = 5000  # anti_analysis.core.scanner.DEFAULT_MAX_DETECTIONS
MAX_DETECTIONS = 100_000  # far below the core's HARD_MAX_DETECTIONS (1_000_000); pages keep responses small
MAX_STRING_CHARS = 4096  # anti_analysis.core.matchers.MAX_STRING_CHARS: longer strings are cut by the core
MAX_EXTRACTED_STRINGS = 200_000  # anti_analysis.core.matchers.MAX_EXTRACTED_STRINGS: extract_strings stops there
MAX_BYTE_MATCHES_PER_RULE = 10_000  # anti_analysis.core.matchers.DEFAULT_MAX_MATCHES_PER_RULE (per rule and region)
MAX_NAME_CHARS = 1024
MAX_TEXT_CHARS = 512

# bn_analysis bounds: sized for what an orchestrating model can relay in one call.
MAX_REGIONS = 64
MAX_REGION_BYTES = 4 * 1024 * 1024
MAX_TOTAL_CODE_BYTES = 16 * 1024 * 1024
MAX_STRINGS = 50_000
MAX_SYMBOLS = 50_000
MAX_XREFS = 50_000
MAX_INSTRUCTIONS = 100_000
MAX_API_REFS = 250_000  # imports + functions + one call reference per xref and wanted name at its target
# (call site, name) pairs the xrefs may make the adapter examine; only already-known pairs go beyond MAX_API_REFS.
MAX_XREF_NAME_VISITS = 4 * MAX_API_REFS

CATEGORIES = ("anti_debug", "anti_vm", "anti_sandbox")
DETECTION_TYPES = ("api_call", "instruction", "constant", "string")
SEVERITY_LABELS = {1: "info", 2: "low", 3: "medium", 4: "high", 5: "critical"}
SAFE_INTEGER = (1 << 53) - 1

# Binary Ninja string types (bn_strings / list_strings) -> the core's encoding names.
_ENCODINGS = {
    "ascii": "ascii",
    "asciistring": "ascii",
    "utf-8": "utf-8",
    "utf8": "utf-8",
    "utf8string": "utf-8",
    "utf-16": "utf-16",
    "utf16": "utf-16",
    "utf-16le": "utf-16",
    "utf16string": "utf-16",
    "utf-32": "utf-32",
    "utf32": "utf-32",
    "utf32string": "utf-32",
}

# ---------------------------------------------------------------------------
# schemas
# ---------------------------------------------------------------------------

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
PAGE_KEYS = ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"]


def _page_schema(item: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "type": "object",
        "required": list(PAGE_KEYS),
        "properties": {
            "items": {"type": "array", "items": item},
            "total": {"type": "integer", "minimum": 0},
            "offset": {"type": "integer", "minimum": 0},
            "limit": {"type": "integer", "minimum": 1},
            "returned": {"type": "integer", "minimum": 0},
            "truncated": {"type": "boolean"},
            "next_offset": {"type": ["integer", "null"]},
        },
    }


_DETECTION_FIELDS = {
    "rule_id": {"type": "string"},
    "rule_name": {"type": "string"},
    "category": {"enum": list(CATEGORIES)},
    "detection_type": {"enum": list(DETECTION_TYPES)},
    "severity": {"type": "integer", "minimum": 1, "maximum": 5},
    "severity_label": {"enum": list(SEVERITY_LABELS.values())},
    "confidence": {"type": "number", "minimum": 0, "maximum": 1},
    "evidence": {"enum": ["bytes", "call", "import", "symbol", "string", "immediate"]},
    "detail": {"type": "string"},
}
_DETECTION_REQUIRED = list(_DETECTION_FIELDS)

FILE_DETECTION = {
    "type": "object",
    "required": ["file_offset"] + _DETECTION_REQUIRED,
    "properties": dict(_DETECTION_FIELDS, file_offset={"type": "integer", "minimum": 0}),
}
BN_DETECTION = {
    "type": "object",
    "required": ["address"] + _DETECTION_REQUIRED,
    "properties": dict(_DETECTION_FIELDS, address=HEX),
}

SUMMARY_SCHEMA = {
    "type": "object",
    "required": ["total", "by_category", "by_severity", "max_severity", "dropped"],
    "properties": {
        "total": {"type": "integer", "minimum": 0},
        "by_category": {
            "type": "object",
            "required": list(CATEGORIES),
            "properties": {name: {"type": "integer", "minimum": 0} for name in CATEGORIES},
        },
        "by_severity": {
            "type": "object",
            "required": list(SEVERITY_LABELS.values()),
            "properties": {name: {"type": "integer", "minimum": 0} for name in SEVERITY_LABELS.values()},
        },
        "max_severity": {"type": ["integer", "null"], "minimum": 1, "maximum": 5},
        "dropped": {"type": "integer", "minimum": 0},
    },
}

BY_RULE_SCHEMA = {
    "type": "array",
    "maxItems": MAX_RULES,
    "items": {
        "type": "object",
        "required": ["rule_id", "rule_name", "category", "severity", "count", "max_confidence", "dropped"],
        "properties": {
            "rule_id": {"type": "string"},
            "rule_name": {"type": "string"},
            "category": {"enum": list(CATEGORIES)},
            "severity": {"type": "integer", "minimum": 1, "maximum": 5},
            "count": {"type": "integer", "minimum": 0},
            "max_confidence": {"type": ["number", "null"], "minimum": 0, "maximum": 1},
            "dropped": {"type": "integer", "minimum": 0},
        },
    },
}

RULE_SET_SCHEMA = {
    "type": "object",
    "required": ["builtin", "custom_rules", "rules", "active_rules"],
    "properties": {
        "builtin": {"type": "boolean"},
        "custom_rules": {"type": "integer", "minimum": 0},
        "rules": {"type": "integer", "minimum": 0, "maximum": MAX_RULES},
        "active_rules": {"type": "integer", "minimum": 0, "maximum": MAX_RULES},
    },
}

STATS_SCHEMA = {
    "type": "object",
    "required": ["regions", "bytes", "strings", "api_refs", "immediates", "raw_detections"],
    "properties": {
        name: {"type": "integer", "minimum": 0}
        for name in ("regions", "bytes", "strings", "api_refs", "immediates", "raw_detections")
    },
}

SCAN_DATA_SCHEMA = {
    "type": "object",
    "required": ["file", "detections", "summary", "by_rule", "rule_set", "stats", "limitations"],
    "properties": {
        "file": {
            "type": "object",
            "required": ["name", "size", "format", "sha256"],
            "properties": {
                "name": {"type": "string"},
                "size": {"type": "integer", "minimum": 1},
                "format": {"type": "string"},
                "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            },
        },
        "detections": _page_schema(FILE_DETECTION),
        "summary": SUMMARY_SCHEMA,
        "by_rule": BY_RULE_SCHEMA,
        "rule_set": RULE_SET_SCHEMA,
        "stats": STATS_SCHEMA,
        "limitations": {"type": "array", "maxItems": 8, "items": {"type": "string"}},
    },
}

BN_DATA_SCHEMA = {
    "type": "object",
    "required": ["detections", "summary", "by_rule", "rule_set", "stats", "inputs"],
    "properties": {
        "detections": _page_schema(BN_DETECTION),
        "summary": SUMMARY_SCHEMA,
        "by_rule": BY_RULE_SCHEMA,
        "rule_set": RULE_SET_SCHEMA,
        "stats": STATS_SCHEMA,
        "inputs": {
            "type": "object",
            "required": ["code_regions", "code_bytes", "strings", "imports", "functions", "xrefs", "instructions",
                         "aligned_to_instructions"],
            "properties": {
                "code_regions": {"type": "integer", "minimum": 0},
                "code_bytes": {"type": "integer", "minimum": 0},
                "strings": {"type": "integer", "minimum": 0},
                "imports": {"type": "integer", "minimum": 0},
                "functions": {"type": "integer", "minimum": 0},
                "xrefs": {"type": "integer", "minimum": 0},
                "instructions": {"type": "integer", "minimum": 0},
                "aligned_to_instructions": {"type": "boolean"},
            },
        },
    },
}

RULE_ITEM = {
    "type": "object",
    "required": ["id", "name", "category", "detection_type", "severity", "severity_label", "confidence",
                 "description", "pattern_count", "patterns"],
    "properties": {
        "id": {"type": "string"},
        "name": {"type": "string"},
        "category": {"enum": list(CATEGORIES)},
        "detection_type": {"enum": list(DETECTION_TYPES)},
        "severity": {"type": "integer", "minimum": 1, "maximum": 5},
        "severity_label": {"enum": list(SEVERITY_LABELS.values())},
        "confidence": {"type": "number", "minimum": 0, "maximum": 1},
        "description": {"type": "string"},
        "pattern_count": {"type": "integer", "minimum": 1, "maximum": 64},
        "patterns": {"type": ["array", "null"], "maxItems": 64},
    },
}

LIST_DATA_SCHEMA = {
    "type": "object",
    "required": ["rules", "rule_set", "by_category", "by_detection_type"],
    "properties": {
        "rules": _page_schema(RULE_ITEM),
        "rule_set": {
            "type": "object",
            "required": ["builtin", "custom_rules", "rules"],
            "properties": {
                "builtin": {"type": "boolean"},
                "custom_rules": {"type": "integer", "minimum": 0},
                "rules": {"type": "integer", "minimum": 0, "maximum": MAX_RULES},
            },
        },
        "by_category": {
            "type": "object",
            "required": list(CATEGORIES),
            "properties": {name: {"type": "integer", "minimum": 0} for name in CATEGORIES},
        },
        "by_detection_type": {
            "type": "object",
            "required": list(DETECTION_TYPES),
            "properties": {name: {"type": "integer", "minimum": 0} for name in DETECTION_TYPES},
        },
    },
}


def _rule_arguments() -> Dict[str, Dict[str, Any]]:
    """Arguments shared by every tool: the rule set and its filters."""
    return {
        "rules_json": {
            "type": "string",
            "minLength": 1,
            "maxLength": MAX_RULES_JSON_CHARS,
            "description": "Optional custom rules document, the plugin's rules-file format: "
            '{"version": 1, "rules": [{"id", "name", "category", "description", "detection_type", '
            '"patterns", "severity", "confidence"?}, ...]} or a bare list of rules. Merged with the built-in '
            "rules (same id replaces) unless builtin_rules is false.",
        },
        "builtin_rules": {
            "type": "boolean",
            "default": True,
            "description": "Use the built-in rules (default true). With false, only rules_json is used.",
        },
        "categories": {
            "type": "array",
            "minItems": 1,
            "maxItems": len(CATEGORIES),
            "uniqueItems": True,
            "items": {"enum": list(CATEGORIES)},
            "description": "Only rules of these categories (default: all).",
        },
        "min_severity": {
            "type": "integer",
            "minimum": 1,
            "maximum": 5,
            "default": 1,
            "description": "Only rules of at least this severity (1 info .. 5 critical; default 1).",
        },
    }


def _scan_arguments() -> Dict[str, Dict[str, Any]]:
    """Arguments shared by the two scan tools."""
    arguments = _rule_arguments()
    arguments.update(
        {
            "min_confidence": {
                "type": "number",
                "minimum": 0,
                "maximum": 1,
                "default": 0,
                "description": "Drop detections below this confidence (0..1; default 0). Single INT3/UD2/CPUID "
                "bytes score 0.2, so 0.3 hides most compiler noise.",
            },
            "max_per_rule": {
                "type": "integer",
                "minimum": 1,
                "maximum": MAX_DETECTIONS,
                "default": DEFAULT_MAX_PER_RULE,
                "description": f"Most detections kept per rule, lowest addresses first (default {DEFAULT_MAX_PER_RULE}).",
            },
            "max_detections": {
                "type": "integer",
                "minimum": 1,
                "maximum": MAX_DETECTIONS,
                "default": DEFAULT_MAX_DETECTIONS,
                "description": "Most detections kept in total, highest severity and confidence first "
                f"(default {DEFAULT_MAX_DETECTIONS}).",
            },
            # A scan keeps at most MAX_DETECTIONS detections, so no page can start beyond that.
            "offset": dict(offset_schema("Index of the first detection to return (paging; default 0)."),
                           maximum=MAX_DETECTIONS),
            "limit": limit_schema(100, 1000, "Most detections to return (paging; default 100, at most 1000)."),
        }
    )
    return arguments


# ---------------------------------------------------------------------------
# shared helpers
# ---------------------------------------------------------------------------

def _core(ctx: CallContext, module: str) -> Any:
    return ctx.import_core(PLUGIN_ID, PACKAGE, module)


def _load_rules(args: Dict[str, Any], ctx: CallContext) -> Tuple[Any, Dict[str, Any]]:
    """The rule set the call asks for (built-in, custom, or both), as the plugin's ``load_ruleset`` builds it."""
    rules = _core(ctx, "rules")
    errors = _core(ctx, "errors")
    use_builtin = args["builtin_rules"]
    text = args.get("rules_json")
    if not use_builtin and text is None:
        raise InputError("builtin_rules is false but no rules_json was given: there would be no rules to apply")
    ruleset = rules.RuleSet.builtin() if use_builtin else rules.RuleSet(())
    custom = 0
    if text is not None:
        try:
            parsed = rules.RuleSet.from_json(text)
            custom = len(parsed)
            ruleset = ruleset.merged(parsed)
        except errors.ParseError as exc:
            raise InputError(f"rules_json is not a valid rules document: {exc}") from None
    if not len(ruleset):
        raise InputError("the rule set is empty: rules_json holds no rules")
    info = {"builtin": use_builtin, "custom_rules": custom, "rules": len(ruleset)}
    return ruleset, info


def _active(ruleset: Any, args: Dict[str, Any]) -> Any:
    """The rules a scan applies (``scanner.scan`` applies the same filter to the rule set it is given)."""
    return ruleset.filter(categories=args.get("categories"), min_severity=args["min_severity"])


def _options(args: Dict[str, Any], ctx: CallContext) -> Any:
    scanner = _core(ctx, "scanner")
    categories = args.get("categories")
    return scanner.ScanOptions(
        min_severity=args["min_severity"],
        min_confidence=float(args["min_confidence"]),
        categories=frozenset(categories) if categories else None,
        max_per_rule=args["max_per_rule"],
        max_detections=args["max_detections"],
    )


def _run_scan(snapshot: Any, ruleset: Any, options: Any, ctx: CallContext) -> Any:
    scanner = _core(ctx, "scanner")
    errors = _core(ctx, "errors")
    try:
        return scanner.scan(snapshot, ruleset, options, cancelled=ctx.should_stop)
    except errors.ScanCancelled:
        ctx.check()  # raises the precise error: timeout or cancelled
        raise


def _detection(detection: Any, location: Dict[str, Any]) -> Dict[str, Any]:
    rule = detection.rule
    item = dict(location)
    item.update(
        {
            "rule_id": rule.id,
            "rule_name": rule.name,
            "category": rule.category.lower(),
            "detection_type": rule.detection_type.lower(),
            "severity": rule.severity,
            "severity_label": SEVERITY_LABELS[rule.severity],
            "confidence": detection.confidence,
            "evidence": detection.source,
            "detail": detection.detail,
        }
    )
    return item


def _summaries(result: Any, ruleset: Any) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Totals by category and severity, and one row per rule that matched or lost detections to a limit."""
    detections = result.detections
    by_category = {name: 0 for name in CATEGORIES}
    by_severity = {label: 0 for label in SEVERITY_LABELS.values()}
    rows: Dict[str, Dict[str, Any]] = {}
    for detection in detections:
        rule = detection.rule
        by_category[rule.category.lower()] += 1
        by_severity[SEVERITY_LABELS[rule.severity]] += 1
        row = rows.setdefault(rule.id, _rule_row(rule))
        row["count"] += 1
        best = row["max_confidence"]
        row["max_confidence"] = detection.confidence if best is None else max(best, detection.confidence)
    for rule_id, count in result.truncated.items():  # ids of rules of the scanned rule set
        rows.setdefault(rule_id, _rule_row(ruleset.get(rule_id)))["dropped"] += count
    summary = {
        "total": len(detections),
        "by_category": by_category,
        "by_severity": by_severity,
        "max_severity": max((d.rule.severity for d in detections), default=None),
        "dropped": sum(result.truncated.values()),
    }
    ordered = sorted(rows.values(), key=lambda row: (-row["severity"], -row["count"], row["rule_id"]))
    return summary, ordered


def _rule_row(rule: Any) -> Dict[str, Any]:
    return {
        "rule_id": rule.id,
        "rule_name": rule.name,
        "category": rule.category.lower(),
        "severity": rule.severity,
        "count": 0,
        "max_confidence": None,
        "dropped": 0,
    }


def _stats(result: Any) -> Dict[str, int]:
    stats = result.stats
    return {name: int(stats.get(name, 0)) for name in STATS_SCHEMA["required"]}


def _report_truncation(result: Any, ruleset: Any, args: Dict[str, Any], ctx: CallContext) -> None:
    if result.truncated:
        ctx.mark_truncated(
            f"{sum(result.truncated.values())} detections were dropped by the scan limits (max_per_rule="
            f"{args['max_per_rule']}, max_detections={args['max_detections']}); by_rule shows how many per rule"
        )
    # The core's byte matcher stops after MAX_BYTE_MATCHES_PER_RULE matches of a rule in one region (and after
    # RAW_MATCH_LIMIT raw matches of a pattern) and does not count what it skipped, so neither 'dropped' nor by_rule
    # can show it.  scanner.scan names every such cap it hit in result.notes ("<rule id>: ..."), exactly.
    notes = [str(note) for note in (getattr(result, "notes", None) or ())]
    if not notes:
        return
    byte_rules = {rule.id for rule in ruleset.by_type("INSTRUCTION")}
    capped = set()
    for note in notes:
        cut = note.find(": ")
        while cut != -1:
            if note[:cut] in byte_rules:
                capped.add(note[:cut])
                break
            cut = note.find(": ", cut + 1)
    shown = "; ".join(clip_text(note, 240) for note in notes[:3])
    more = f" (and {len(notes) - 3} more)" if len(notes) > 3 else ""
    ctx.mark_truncated(
        f"byte-pattern matching stopped at the core's caps (at most {MAX_BYTE_MATCHES_PER_RULE} matches of a rule per "
        f"code region), so these rules may have more matches than counted: "
        f"{', '.join(sorted(capped)[:16]) or 'see the core notes'} (core notes: {shown}{more})"
    )


def _rule_set_info(info: Dict[str, Any], active: Any) -> Dict[str, Any]:
    return dict(info, active_rules=len(active))


# ---------------------------------------------------------------------------
# anti-analysis-seeker.scan (raw_bytes)
# ---------------------------------------------------------------------------

RAW_LIMITATIONS = (
    "byte patterns are matched anywhere in the file, not only at instruction boundaries; low-confidence "
    "matches (single INT3/UD2/CPUID bytes) are often padding or compiler code",
    "API names are matched only as identifier strings found in the file (import names), with reduced "
    "confidence; call sites are not known",
    "CONSTANT rules need instruction operands and never match in a raw byte scan; use "
    "anti-analysis-seeker.scan_bn_analysis with Binary Ninja disassembly for them",
    "offsets are file offsets, not virtual addresses",
)


def _scan(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    binary = ctx.binary
    if binary.size == 0:
        raise UnsupportedBinaryError(f"{binary.name} is empty: there are no bytes to scan", details={"format": "empty"})
    models = _core(ctx, "models")
    matchers = _core(ctx, "matchers")
    ruleset, info = _load_rules(args, ctx)
    active = _active(ruleset, args)
    options = _options(args, ctx)
    # Exactly the snapshot scanner.scan_buffer(data, 0, ruleset, options, min_string_length) builds; calling
    # scanner.scan directly adds the cancellation callback that scan_buffer does not take.
    region = models.CodeRegion(0, binary.data)
    strings = matchers.extract_strings(region.data, region.start, args["min_string_length"])
    ctx.check()
    if len(strings) >= MAX_EXTRACTED_STRINGS:
        ctx.mark_truncated(
            f"the file holds more than {MAX_EXTRACTED_STRINGS} strings; string extraction stopped there, so strings "
            "and API names after it were not matched (raise min_string_length to extract fewer)"
        )
    snapshot = models.BinarySnapshot(
        regions=[region],
        strings=strings,
        api_refs=matchers.api_refs_from_strings(strings),
        immediates=[],
    )
    result = _run_scan(snapshot, ruleset, options, ctx)
    _report_truncation(result, ruleset, args, ctx)
    summary, by_rule = _summaries(result, ruleset)
    detections = [_detection(item, {"file_offset": item.offset}) for item in result.detections]
    data = {
        "file": {"name": binary.name, "size": binary.size, "format": binary.format, "sha256": binary.sha256},
        "detections": ctx.page(detections, args["offset"], args["limit"]),
        "summary": summary,
        "by_rule": by_rule,
        "rule_set": _rule_set_info(info, active),
        "stats": _stats(result),
        "limitations": list(RAW_LIMITATIONS),
    }
    warnings = []
    if binary.format not in ("pe", "elf", "macho", "macho_fat", "mz"):
        warnings.append(f"{binary.name} is not a recognised executable format ({binary.format}); it was scanned as "
                        "raw bytes (for example shellcode or a memory dump)")
    return ToolResult(data, warnings=warnings)


# ---------------------------------------------------------------------------
# anti-analysis-seeker.scan_bn_analysis (bn_analysis)
# ---------------------------------------------------------------------------

_REGISTER = re.compile(
    r"(?:[re]?[abcd]x|[abcd][lh]|[re]?(?:si|di|bp|sp)|(?:si|di|bp|sp)l|r(?:[89]|1[0-5])[dwb]?|[re]?ip"
    r"|[cdefgs]s|[xyz]mm[0-9]{1,2}|st[0-7]?|mm[0-7]|[cd]r[0-9]{1,2}|k[0-7])"
)
_PREFIXES = frozenset({"lock", "rep", "repe", "repz", "repne", "repnz", "bnd", "notrack", "data16", "addr32"})
_TOKEN = re.compile(
    r"\s*(?:(?P<open>\[)|(?P<close>\])|(?P<sep>,)"
    r"|(?P<num>0[xX][0-9a-fA-F]+|[0-9][0-9a-fA-F]*[hH]|[0-9]+)(?![A-Za-z0-9_])"
    r"|(?P<word>[A-Za-z_.$?@][A-Za-z0-9_.$?@]*)|(?P<other>\S))"
)


def tokenize_instruction(text: str) -> List[Tuple[str, str, int]]:
    """Split one Binary Ninja disassembly line into the core's ``(kind, text, value)`` tokens.

    The same token kinds ``bn_adapter.convert_tokens`` produces from Binary Ninja's own tokens:
    ``instruction`` (the mnemonic), ``register``, ``integer``, ``begin_mem``/``end_mem`` (``[``/``]``),
    ``separator`` (``,``) and ``text`` (size keywords, symbols, ``+``/``-``/``:``).  This only re-splits the
    text Binary Ninja printed; it decodes nothing.
    """
    tokens: List[Tuple[str, str, int]] = []
    position = 0
    length = len(text)
    mnemonic_seen = False
    while position < length:
        match = _TOKEN.match(text, position)
        if match is None:  # only trailing whitespace is left
            break
        position = match.end()
        if match.group("open"):
            tokens.append(("begin_mem", "[", 0))
        elif match.group("close"):
            tokens.append(("end_mem", "]", 0))
        elif match.group("sep"):
            tokens.append(("separator", ",", 0))
        elif match.group("num"):
            digits = match.group("num")
            if digits[:2] in ("0x", "0X"):
                value = int(digits, 16)
            elif digits[-1] in "hH":
                value = int(digits[:-1], 16)
            else:
                value = int(digits, 10)
            tokens.append(("integer", digits, value))
        elif match.group("word"):
            word = match.group("word")
            folded = word.lower()
            if not mnemonic_seen:
                if folded in _PREFIXES:
                    tokens.append(("text", word, 0))
                    continue
                mnemonic_seen = True
                tokens.append(("instruction", word, 0))
            elif _REGISTER.fullmatch(folded):
                tokens.append(("register", folded, 0))
            else:
                tokens.append(("text", word, 0))
        else:
            tokens.append(("text", match.group("other"), 0))
    return tokens


def _symbols_schema(description: str) -> Dict[str, Any]:
    return {
        "type": "array",
        "maxItems": MAX_SYMBOLS,
        "description": description,
        "items": object_schema(
            {
                "address": address_schema("Address of the symbol (import slot, thunk or function start)."),
                "name": {"type": "string", "minLength": 1, "maxLength": MAX_NAME_CHARS,
                         "description": "Symbol name as Binary Ninja shows it (for example IsDebuggerPresent)."},
            },
            ["address", "name"],
        ),
    }


ANALYSIS_SCHEMA = object_schema(
    {
        "code": {
            "type": "array",
            "maxItems": MAX_REGIONS,
            "description": "Bytes of the code to search for byte patterns (RDTSC, INT 2Dh, VMware backdoor, PEB "
            "access...). From Binary Ninja: for each executable segment of list_segments (or each function range), "
            "read its bytes with bn_bytes_at / hexdump_address and add {start, data_hex}. At most "
            f"{MAX_TOTAL_CODE_BYTES // (1024 * 1024)} MiB in total.",
            "items": object_schema(
                {
                    "start": address_schema("Virtual address of the first byte."),
                    "data_hex": hex_bytes_schema("The bytes, two hex digits per byte.", MAX_REGION_BYTES),
                },
                ["start", "data_hex"],
            ),
        },
        "strings": {
            "type": "array",
            "maxItems": MAX_STRINGS,
            "description": "Binary Ninja's strings (bn_strings, list_strings or list_all_strings): {address, value, "
            "encoding?} for each string; matched against VM/sandbox artifact strings and, when identifier-like, "
            "against API names.",
            "items": object_schema(
                {
                    "address": address_schema("Address of the string."),
                    "value": {"type": "string", "minLength": 1, "maxLength": MAX_STRING_CHARS,
                              "description": "The decoded string."},
                    "encoding": {"type": "string", "maxLength": 32,
                                 "description": "Optional: ascii, utf-8, utf-16 or utf-32 (Binary Ninja's "
                                 "AsciiString/Utf16String... names are accepted); default ascii."},
                },
                ["address", "value"],
            ),
        },
        "imports": _symbols_schema(
            "Imported functions from list_imports: {address, name} per import (the import slot or thunk address)."
        ),
        "functions": _symbols_schema(
            "Function symbols from bn_functions: {address, name} per function. Only names that contain an API name "
            "of the rule set are used (statically linked or renamed API wrappers)."
        ),
        "xrefs": {
            "type": "array",
            "maxItems": MAX_XREFS,
            "description": "Code references to the supplied imports and functions (the call sites): for each import "
            "whose name matters, call get_xrefs_to / bn_xrefs on its address and add {from: the referencing "
            "instruction, to: the import address, function?: the containing function}. Every 'to' must be the "
            "address of a supplied import or function.",
            "items": object_schema(
                {
                    "from": address_schema("Address of the referencing instruction (normally a call)."),
                    "to": address_schema("Address of the referenced import or function."),
                    "function": address_schema("Optional start of the function containing 'from' (not used)."),
                },
                ["from", "to"],
            ),
        },
        "instructions": {
            "type": "array",
            "maxItems": MAX_INSTRUCTIONS,
            "description": "Disassembly lines from fetch_disassembly / bn_decompile (disassembly view) of the "
            "functions to examine: {address, text} per instruction, text without address or bytes, for example "
            "'mov rax, qword [gs:0x60]'. Their operands are what CONSTANT rules (PEB.BeingDebugged, NtGlobalFlag, "
            "ProcessDebugPort arguments...) match; include the instructions before calls of "
            "NtQueryInformationProcess/NtSetInformationThread and after FS/GS reads.",
            "items": object_schema(
                {
                    "address": address_schema("Address of the instruction."),
                    "text": {"type": "string", "minLength": 1, "maxLength": MAX_TEXT_CHARS,
                             "description": "The instruction text, mnemonic first."},
                    "function": address_schema("Optional start of the containing function (not used)."),
                },
                ["address", "text"],
            ),
        },
    },
    [],
    description="Binary Ninja data of one binary (supply the fields you have; at least one must be non-empty).",
)


def _encoding(value: Optional[str]) -> str:
    if not value:
        return "ascii"
    return _ENCODINGS.get(value.strip().lower(), "ascii")


def _wanted(normalize: Any, names: Sequence[str]) -> Any:
    """``bn_adapter.collect_api_refs``'s filter: a symbol is used when its normalised name contains an API name."""

    def wanted(name: str) -> bool:
        normalized = normalize(name).lower()
        return bool(normalized) and any(api in normalized for api in names)

    return wanted


def _scan_bn_analysis(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    analysis = args["analysis"]
    code = analysis.get("code", [])
    strings_in = analysis.get("strings", [])
    imports = analysis.get("imports", [])
    functions = analysis.get("functions", [])
    xrefs = analysis.get("xrefs", [])
    instructions = analysis.get("instructions", [])
    if not any((code, strings_in, imports, functions, instructions)):
        raise InputError(
            "the supplied analysis holds no data: supply at least one of code, strings, imports, functions or "
            "instructions (xrefs alone refer to nothing)"
        )
    align = args["align_to_instructions"]
    if align and not instructions:
        raise InputError("align_to_instructions needs instructions: supply the disassembly lines of the code")

    models = _core(ctx, "models")
    matchers = _core(ctx, "matchers")
    disasm = _core(ctx, "disasm")
    names = _core(ctx, "names")
    ruleset, info = _load_rules(args, ctx)
    active = _active(ruleset, args)
    options = _options(args, ctx)

    pieces: List[Tuple[int, bytes]] = []
    total = 0
    for index, item in enumerate(code):
        data = parse_hex_bytes(item["data_hex"], f"analysis.code[{index}].data_hex")
        total += len(data)
        if total > MAX_TOTAL_CODE_BYTES:
            raise LimitExceededError(
                f"the supplied code exceeds {MAX_TOTAL_CODE_BYTES} bytes in total (at analysis.code[{index}]); "
                "scan the executable segments in several calls",
                details={"max_bytes": MAX_TOTAL_CODE_BYTES},
            )
        if data:
            start = parse_address(item["start"], f"analysis.code[{index}].start")
            if start + len(data) - 1 > MAX_ADDRESS:
                raise InputError(
                    f"analysis.code[{index}] ({len(data)} bytes at {hex_address(start)}) runs past the end of the "
                    "64-bit address space",
                    details={"path": f"$.analysis.code[{index}]"},
                )
            pieces.append((start, data))
    ctx.check()
    # Contiguous pieces (a segment read in several chunks) become one region, as bn_adapter.collect_code_regions
    # merges ranges before reading them: a byte pattern that straddles a chunk boundary still matches, and patterns
    # that look at their neighbours see the real adjacent bytes.  Overlapping pieces stay separate regions (their
    # bytes may disagree); the core de-duplicates detections at the same address.
    groups: List[Tuple[int, List[bytes]]] = []
    group_end = -1
    for start, data in sorted(pieces, key=lambda piece: piece[0]):
        if groups and start == group_end:
            groups[-1][1].append(data)
        else:
            groups.append((start, [data]))
        group_end = start + len(data)
    regions = [models.CodeRegion(start, parts[0] if len(parts) == 1 else b"".join(parts)) for start, parts in groups]

    strings = [
        models.StringRef(parse_address(item["address"], f"analysis.strings[{index}].address"), item["value"],
                         _encoding(item.get("encoding")))
        for index, item in enumerate(strings_in)
    ]

    wanted = _wanted(names.normalize_api_name, sorted(active.api_names()))
    # Every symbol name at an address: an import slot or thunk may carry several (IsDebuggerPresent and
    # __imp_IsDebuggerPresent, or an import and a renamed function), and bn_adapter.collect_api_refs turns the code
    # references of each wanted symbol into call references.
    # Only the wanted names are kept (insertion-ordered, without duplicates); an address with none is still known.
    by_address: Dict[int, Dict[str, None]] = {}
    api_refs = []
    seen = set()

    def add(offset: int, name: str, kind: str) -> None:
        key = (offset, name, kind)
        if key not in seen:
            if len(api_refs) >= MAX_API_REFS:
                raise LimitExceededError(
                    f"the supplied symbols and xrefs make more than {MAX_API_REFS} API references; supply only the "
                    "imports, functions and call sites of the APIs the rules name",
                    details={"max_api_refs": MAX_API_REFS},
                )
            seen.add(key)
            api_refs.append(models.ApiRef(offset, name, kind))

    for field_name, kind, items in (("imports", "import", imports), ("functions", "symbol", functions)):
        for index, item in enumerate(items):
            address = parse_address(item["address"], f"analysis.{field_name}[{index}].address")
            name = item["name"]
            listed = by_address.setdefault(address, {})
            if wanted(name):
                listed[name] = None
                add(address, name, kind)
    # Each xref walks every wanted name at its target, so the work is xrefs x names: a (from, to) pair is walked
    # once, the walk is bounded (MAX_XREF_NAME_VISITS) and the deadline is checked as it goes.
    walked = set()
    visits = 0
    for index, item in enumerate(xrefs):
        if index % 256 == 255:
            ctx.check()
        target = parse_address(item["to"], f"analysis.xrefs[{index}].to")
        symbols = by_address.get(target)
        if symbols is None:
            raise InputError(
                f"analysis.xrefs[{index}].to ({hex_address(target)}) is not the address of a supplied import or "
                "function",
                details={"path": f"$.analysis.xrefs[{index}].to"},
            )
        source = parse_address(item["from"], f"analysis.xrefs[{index}].from")
        if (source, target) in walked:
            continue
        walked.add((source, target))
        visits += len(symbols)
        if visits > MAX_XREF_NAME_VISITS:
            raise LimitExceededError(
                f"the supplied xrefs and symbol names make more than {MAX_XREF_NAME_VISITS} (call site, name) pairs "
                f"to examine (at analysis.xrefs[{index}]); supply only the imports, functions and call sites of the "
                "APIs the rules name",
                details={"max_xref_name_visits": MAX_XREF_NAME_VISITS},
            )
        for name in symbols:
            add(source, name, "call")
    if active.by_type("API_CALL"):
        api_refs.extend(matchers.api_refs_from_strings(strings))  # as bn_adapter.build_snapshot does
    ctx.check()

    immediates = []
    starts = set()
    for index, item in enumerate(instructions):
        address = parse_address(item["address"], f"analysis.instructions[{index}].address")
        starts.add(address)
        immediates.extend(disasm.parse_instruction_tokens(address, tokenize_instruction(item["text"])))
        if index % 4096 == 4095:
            ctx.check()

    snapshot = models.BinarySnapshot(
        regions=regions,
        strings=strings,
        api_refs=api_refs,
        immediates=immediates,
        instruction_filter=starts.__contains__ if align else None,
    )
    result = _run_scan(snapshot, ruleset, options, ctx)
    _report_truncation(result, ruleset, args, ctx)
    summary, by_rule = _summaries(result, ruleset)
    detections = [_detection(item, {"address": hex_address(item.offset)}) for item in result.detections]

    if regions and not align:
        ctx.warn("byte patterns were not checked against instruction boundaries (align_to_instructions is false)")
    if not regions and active.by_type("INSTRUCTION"):
        ctx.warn("no code bytes were supplied, so INSTRUCTION rules (byte patterns) could not match")
    if not instructions and active.by_type("CONSTANT"):
        ctx.warn("no instructions were supplied, so CONSTANT rules (PEB offsets, debug-query arguments) could not match")
    elif instructions and not xrefs and active.near_api_names():
        ctx.warn("no xrefs (call sites) were supplied, so CONSTANT rules that need a nearby API call could not match")
    if not detections:
        ctx.warn("no anti-analysis indicator was found in the supplied data; data missing from it can hide real checks")

    data = {
        "detections": ctx.page(detections, args["offset"], args["limit"]),
        "summary": summary,
        "by_rule": by_rule,
        "rule_set": _rule_set_info(info, active),
        "stats": _stats(result),
        "inputs": {
            "code_regions": len(pieces),
            "code_bytes": total,
            "strings": len(strings),
            "imports": len(imports),
            "functions": len(functions),
            "xrefs": len(xrefs),
            "instructions": len(instructions),
            "aligned_to_instructions": align,
        },
    }
    return ToolResult(data)


# ---------------------------------------------------------------------------
# anti-analysis-seeker.list_rules (none)
# ---------------------------------------------------------------------------

def _json_safe(value: Any) -> Any:
    """Rule patterns as JSON values: integers beyond 2**53-1 (64-bit constants) become hex strings."""
    if isinstance(value, bool) or value is None or isinstance(value, (str, float)):
        return value
    if isinstance(value, int):
        return value if -SAFE_INTEGER <= value <= SAFE_INTEGER else hex(value)
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}
    return [_json_safe(item) for item in value]  # lists and tuples (the only other pattern values)


def _list_rules(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    ruleset, info = _load_rules(args, ctx)
    types = args.get("detection_types")
    selected = ruleset.filter(
        categories=args.get("categories"),
        min_severity=args["min_severity"],
        detection_types=[item.upper() for item in types] if types else None,
    )
    include = args["include_patterns"]
    rules = [
        {
            "id": rule.id,
            "name": rule.name,
            "category": rule.category.lower(),
            "detection_type": rule.detection_type.lower(),
            "severity": rule.severity,
            "severity_label": SEVERITY_LABELS[rule.severity],
            "confidence": rule.confidence,
            "description": rule.description,
            "pattern_count": len(rule.patterns),
            "patterns": _json_safe(rule.to_dict()["patterns"]) if include else None,
        }
        for rule in selected
    ]
    by_category = {name: 0 for name in CATEGORIES}
    by_type = {name: 0 for name in DETECTION_TYPES}
    for rule in rules:
        by_category[rule["category"]] += 1
        by_type[rule["detection_type"]] += 1
    return {
        "rules": ctx.page(rules, args["offset"], args["limit"]),
        "rule_set": info,
        "by_category": by_category,
        "by_detection_type": by_type,
    }


# ---------------------------------------------------------------------------
# tools
# ---------------------------------------------------------------------------

_RAW_INPUT = _scan_arguments()
_RAW_INPUT.update(
    {
        "path": dict(PATH_SCHEMA),
        "min_string_length": {
            "type": "integer",
            "minimum": 1,
            "maximum": 256,
            "default": 4,
            "description": "Shortest ASCII/UTF-16LE string extracted from the file (default 4).",
        },
    }
)

_BN_INPUT = _scan_arguments()
_BN_INPUT.update(
    {
        "analysis": ANALYSIS_SCHEMA,
        "align_to_instructions": {
            "type": "boolean",
            "default": False,
            "description": "Keep byte-pattern matches only at the addresses of supplied instructions, as the plugin "
            "does inside Binary Ninja (default false; needs instructions covering the supplied code).",
        },
    }
)

_LIST_INPUT = _rule_arguments()
_LIST_INPUT.update(
    {
        "detection_types": {
            "type": "array",
            "minItems": 1,
            "maxItems": len(DETECTION_TYPES),
            "uniqueItems": True,
            "items": {"enum": list(DETECTION_TYPES)},
            "description": "Only rules of these detection types (default: all).",
        },
        "include_patterns": {
            "type": "boolean",
            "default": False,
            "description": "Include each rule's patterns (hex byte patterns, API names, constants, strings).",
        },
        "offset": dict(offset_schema("Index of the first rule to return (paging; default 0)."), maximum=MAX_RULES),
        "limit": limit_schema(100, MAX_RULES, f"Most rules to return (paging; default 100, at most {MAX_RULES})."),
    }
)

TOOLS = [
    define_tool(
        name="anti-analysis-seeker.scan",
        title="Scan a file for anti-analysis checks",
        description=(
            "Scan a file's bytes for anti-debug, anti-VM and anti-sandbox indicators with the plugin's rule set: "
            "instruction byte patterns (RDTSC, INT 2Dh, CPUID hypervisor leaves, VMware backdoor, PEB access), API "
            "names found as strings (IsDebuggerPresent, NtQueryInformationProcess...) and VM/sandbox artifact "
            "strings. Works on any file (PE, ELF, shellcode). Returns detections with file offsets, severity and "
            "confidence (paginated), totals by category and severity, and per-rule counts."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(_RAW_INPUT, ["path"]),
        impl=_scan,
        data_schema=SCAN_DATA_SCHEMA,
    ),
    define_tool(
        name="anti-analysis-seeker.scan_bn_analysis",
        title="Scan Binary Ninja data for anti-analysis checks",
        description=(
            "Scan Binary Ninja data of a binary for anti-debug, anti-VM and anti-sandbox checks, as the plugin "
            "does inside Binary Ninja: byte patterns in the supplied code, API calls from imports, functions and "
            "their call sites, constants in context from disassembly (PEB.BeingDebugged and NtGlobalFlag reads, "
            "ProcessDebugPort/ThreadHideFromDebugger arguments) and artifact strings. Returns detections with "
            "addresses (paginated), totals and per-rule counts. Unlike the plugin, string evidence is not "
            "down-weighted for missing code references and library functions are not recognised."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["list_segments", "bn_bytes_at", "bn_strings", "list_imports", "bn_functions", "get_xrefs_to",
                    "bn_xrefs", "fetch_disassembly"],
        input_schema=object_schema(_BN_INPUT, ["analysis"]),
        impl=_scan_bn_analysis,
        data_schema=BN_DATA_SCHEMA,
    ),
    define_tool(
        name="anti-analysis-seeker.list_rules",
        title="List the anti-analysis detection rules",
        description=(
            "List the detection rules the scans apply: id, name, category, detection type, severity, confidence, "
            "description and optionally the patterns. A supplied custom rules document is validated (errors "
            "name the offending rule) and merged with the built-in rules, exactly as the scans would use it."
        ),
        requirement=NONE,
        input_schema=object_schema(_LIST_INPUT, []),
        impl=_list_rules,
        data_schema=LIST_DATA_SCHEMA,
    ),
]
