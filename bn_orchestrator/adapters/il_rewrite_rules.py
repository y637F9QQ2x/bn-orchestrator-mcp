"""Adapter for the il-rewrite-rules plugin (IL Rewrite Rules): rule verification and MLIL simplification.

The plugin's core works on expression trees that mirror Binary Ninja's Medium Level IL, plus a text
language for rules.  It never reads a file, so this adapter has no ``raw_bytes`` tool:

* ``il-rewrite-rules.list_rules`` (``none``) lists the bundled rule packs;
* ``il-rewrite-rules.verify_rules`` (``none``) parses rules and checks each with the core's equivalence
  checker, exactly as the plugin's "Verify Active Rules" command does;
* ``il-rewrite-rules.find_simplifications`` (``bn_analysis``) takes MLIL expressions that the caller copied
  from Binary Ninja (as text, with the expression's width), parses them with the core's expression parser
  and runs the same rule set, soundness guard and rewrite engine the plugin's "Find Simplifications"
  command builds.  Nothing is lifted or guessed from bytes: an expression the core cannot parse is reported
  back, never approximated.
"""

from __future__ import annotations

import functools
import json
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from ..errors import DeadlineExceededError, InputError
from .base import (
    BN_ANALYSIS,
    NONE,
    CallContext,
    ToolResult,
    address_schema,
    define_tool,
    hex_address,
    limit_schema,
    object_schema,
    offset_schema,
    parse_address,
)

PLUGIN_ID = "il-rewrite-rules"
PACKAGE = "il_rewrite"

# Bounds mirrored from the core (il_rewrite.core.limits / il_rewrite.core.config); the core re-checks them.
MAX_TEXT_LENGTH = 8192  # limits.MAX_TEXT_LENGTH: longest pattern, rule or expression text
MAX_WIDTH = 1024  # limits.MAX_WIDTH: widest value in bits
MAX_LOAD_SIZE = 128  # limits.MAX_LOAD_SIZE: largest memory access in bytes
MIN_SAMPLES, MAX_SAMPLES = 100, 100_000  # config.SAMPLES_RANGE: the plugin's verifySamples setting
MAX_ITERATIONS = 10_000  # limits.MAX_ITERATIONS
MAX_SAFE_INT = 9007199254740991

# Bounds of this adapter: sized for what an orchestrating model can relay in one call.
MAX_EXPRESSIONS = 2000
MAX_USER_RULES = 64
MAX_VERIFY_RULES = 256
MAX_PACKS = 16
MAX_ISSUES = 100
MAX_BLOCKED = 100
MAX_STEPS_SHOWN = 32
MAX_RULES_PER_FINDING = 256
MAX_FUNCTIONS = 10_000
MAX_ECHO_CHARS = 1024  # supplied text echoed back in issues / user_rules (the caller already holds it in full)

# Shares of the server's response limit (Config.max_response_bytes) one page of results may fill; the rest
# of the envelope (issues, rule lists, settings, warnings) is bounded by the caps above.
FINDINGS_SHARE = 0.5
VERIFY_SHARE = 0.75

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
NULLABLE_TEXT = {"type": ["string", "null"]}
NULLABLE_INT = {"type": ["integer", "null"], "minimum": 0}
PAGE = {"type": "object", "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"]}
PACK_NAME = {"type": "string", "minLength": 1, "maxLength": 64, "pattern": "^[a-z][a-z0-9_]*$",
             "description": "Name of a bundled rule pack (see il-rewrite-rules.list_rules)."}
RULE_TEXT = {"type": "string", "maxLength": MAX_TEXT_LENGTH,
             "description": "One rule: [name:] pattern => replacement [where conditions] [@ widths]."}


# ---------------------------------------------------------------------------
# shared helpers
# ---------------------------------------------------------------------------

def _hex_value(value: Any) -> Optional[str]:
    """An evaluated value (int, None for undefined, or a store tuple) in the output form of a 64-bit value."""
    if value is None:
        return None
    if isinstance(value, bool):
        return f"0x{int(value):x}"
    if isinstance(value, int):
        return f"0x{value:x}" if value >= 0 else f"-0x{-value:x}"
    if isinstance(value, tuple):  # a store: ("store", address, value, ...)
        parts = [_hex_value(item) if isinstance(item, int) and not isinstance(item, bool) else str(item)
                 for item in value[1:]]
        return "store(" + ", ".join(str(part) for part in parts) + ")"
    return str(value)


def _resolve_packs(rule_packs: Any, requested: Optional[Sequence[str]]) -> Tuple[str, ...]:
    """The requested pack names, de-duplicated in order (default: the plugin's default packs)."""
    if requested is None:
        return tuple(rule_packs.DEFAULT_PACKS)
    chosen: List[str] = []
    for name in requested:
        if name not in rule_packs.PACK_NAMES:
            raise InputError(
                f"unknown rule pack {name!r}; the bundled packs are {', '.join(rule_packs.PACK_NAMES)}",
                details={"known_packs": list(rule_packs.PACK_NAMES)},
            )
        if name not in chosen:
            chosen.append(name)
    return tuple(chosen)


class _Stopped(BaseException):
    """Raised by :func:`_stop_probe` to unwind the core when the call is cancelled or out of time.

    A ``BaseException`` on purpose: the core swallows ``Exception`` from a prover (a pluggable procedure must
    never break verification), and this must reach :func:`_stoppable` instead.
    """


def _stop_probe(ctx: CallContext) -> Callable[[Any], None]:
    """A no-op prover for the core's ``prover`` slot that stops the call at the deadline (a fallback).

    Where the core takes a stop callback (``verify_rule_widths`` and ``build_rule_set``), ``ctx.should_stop``
    is passed to it and polled throughout every check.  The guard's checks on first use and the rewrite
    engine take none in the pinned core; the checker only hands each signature that passed its sampling to
    its optional decision procedure (the plugin passes its SMT back end there, or None).  This probe proves
    nothing -- it returns None, which the core treats exactly like having no prover -- so results are
    unchanged; it only lets such a check end at that point once the call must stop.
    """

    def probe(problem: Any) -> None:
        if ctx.should_stop():
            raise _Stopped()
        return None

    return probe


def _stoppable(impl: Callable[[Dict[str, Any], CallContext], Any]) -> Callable[[Dict[str, Any], CallContext], Any]:
    """Turn a :class:`_Stopped` raised inside the core into the call's timeout / cancellation error."""

    @functools.wraps(impl)
    def run(args: Dict[str, Any], ctx: CallContext) -> Any:
        try:
            return impl(args, ctx)
        except _Stopped:
            ctx.check()  # raises timeout or cancelled
            raise DeadlineExceededError(  # pragma: no cover - the probe only raises once should_stop() holds
                f"{ctx.tool} did not finish within its time limit", details={"timeout_s": ctx.timeout_s}
            ) from None

    return run


def _clip(text: Optional[str], limit: int = MAX_ECHO_CHARS) -> Optional[str]:
    if text is None or len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


def _json_size(value: Any) -> int:
    """An upper bound of the UTF-8 JSON size of ``value`` (ASCII escapes are never shorter than UTF-8)."""
    return len(json.dumps(value, separators=(",", ":"))) + 1


MIN_CLIP_CHARS = 64  # shortest a text is clipped to when one item alone would not fit its share


def _clip_strings(value: Any, limit: int) -> Any:
    """A copy of ``value`` (JSON data) with every string longer than ``limit`` clipped (ending in "...")."""
    if isinstance(value, str):
        return _clip(value, limit)
    if isinstance(value, list):
        return [_clip_strings(item, limit) for item in value]
    if isinstance(value, dict):
        return {key: _clip_strings(item, limit) for key, item in value.items()}
    return value


def _shrink(item: Dict[str, Any], budget: int) -> Dict[str, Any]:
    """A copy of ``item`` made to fit ``budget`` bytes: long texts clipped, then (findings) fewer steps shown."""
    limit = MAX_TEXT_LENGTH
    smaller = item
    while _json_size(smaller) > budget and limit > MIN_CLIP_CHARS:
        limit = max(MIN_CLIP_CHARS, limit // 2)
        smaller = _clip_strings(item, limit)
    steps = smaller.get("steps")
    while isinstance(steps, list) and steps and _json_size(smaller) > budget:
        steps = steps[: len(steps) // 2]  # steps_total still counts them all
        smaller = dict(smaller, steps=steps)
    return smaller


def _fit(ctx: CallContext, page: Dict[str, Any], share: float, what: str) -> Dict[str, Any]:
    """Cut ``page`` short (truncated, next_offset) when its items would not fit their share of the response.

    The first item is always returned (so paging moves on); when it alone exceeds the share, its long texts
    are clipped instead of letting it push the whole response over the server's size limit.
    """
    budget = max(4096, int(ctx.config.max_response_bytes * share))
    kept: List[Any] = []
    used = 0
    for item in page["items"]:
        size = _json_size(item)
        if not kept and size > budget:
            shown = len(item.get("steps") or ())
            item = _shrink(item, budget)
            size = _json_size(item)
            fewer = len(item.get("steps") or ()) < shown
            ctx.mark_truncated(f"the item at offset {page['offset']} of the {what} alone exceeds its share of the "
                               "response size limit; its long texts were clipped (they end in '...')"
                               + ("; only part of its steps is listed (steps_total counts them all)" if fewer else ""))
        if kept and used + size > budget:
            break
        kept.append(item)
        used += size
    if len(kept) < len(page["items"]):
        end = page["offset"] + len(kept)
        ctx.mark_truncated(f"only {len(kept)} of the {len(page['items'])} requested {what} fit the response "
                           f"size limit; continue with offset={end}")
        page.update(items=kept, returned=len(kept), truncated=True, next_offset=end)
    else:
        page["items"] = kept  # the same items, the first one possibly clipped
    return page


def _rule_record(rule: Any) -> Dict[str, Any]:
    return {
        "name": rule.name,
        "text": rule.text,
        "shrinking": bool(rule.shrinking),
        "widths": list(rule.widths) if rule.widths is not None else None,
    }


# ---------------------------------------------------------------------------
# il-rewrite-rules.list_rules
# ---------------------------------------------------------------------------

LIST_DATA_SCHEMA = {
    "type": "object",
    "required": ["packs", "default_packs"],
    "properties": {
        "packs": {
            "type": "array",
            "maxItems": MAX_PACKS,  # the core's fixed set of bundled packs (five today)
            "items": {
                "type": "object",
                "required": ["name", "description", "default", "rules"],
                "properties": {
                    "name": {"type": "string", "description": "Pack name (see the packs argument)."},
                    "description": {"type": "string", "description": "What the pack contains."},
                    "default": {"type": "boolean", "description": "True when the plugin enables the pack by "
                                "default."},
                    "rules": {
                        "type": "array",
                        "description": "The pack's rules.",
                        "items": {
                            "type": "object",
                            "required": ["name", "text", "shrinking", "widths"],
                            "properties": {
                                "name": {"type": "string", "description": "Rule name."},
                                "text": {"type": "string", "description": "Canonical text of the rule."},
                                "shrinking": {"type": "boolean",
                                              "description": "True when the replacement is no larger than the "
                                              "pattern (the rewrite engine applies only shrinking rules)."},
                                "widths": {"type": ["array", "null"], "items": {"type": "integer"},
                                           "description": "The rule's own '@ widths' restriction in bits, or null "
                                           "when it has none."},
                            },
                        },
                    },
                },
            },
        },
        "default_packs": {"type": "array", "items": {"type": "string"},
                          "description": "Names of the packs the plugin enables by default."},
    },
}


def _list_rules(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    rule_packs = ctx.import_core(PLUGIN_ID, PACKAGE, "rule_packs")
    names = _resolve_packs(rule_packs, args.get("packs")) if "packs" in args else tuple(rule_packs.PACK_NAMES)
    packs = []
    for name in names:
        packs.append({
            "name": name,
            "description": rule_packs.PACK_DESCRIPTIONS.get(name, ""),
            "default": name in rule_packs.DEFAULT_PACKS,
            "rules": [_rule_record(rule) for rule in rule_packs.pack_rules(name)],  # the core's fixed bundled set
        })
    return {"packs": packs, "default_packs": list(rule_packs.DEFAULT_PACKS)}


# ---------------------------------------------------------------------------
# il-rewrite-rules.verify_rules
# ---------------------------------------------------------------------------

RESULT_SCHEMA = {
    "type": "object",
    "required": ["width", "equivalent", "vacuous", "exhaustive", "proved", "samples", "small_values",
                 "literal_values", "undefined", "description", "reason", "counterexample", "lhs", "rhs",
                 "operand_widths", "shift_mode", "spelling"],
    "properties": {
        "width": {"type": "integer", "minimum": 1, "maximum": MAX_WIDTH,
                  "description": "Root width in bits this result checked."},
        "equivalent": {"type": "boolean", "description": "True when both sides agreed at this width."},
        "vacuous": {"type": "boolean", "description": "True when nothing was checked because the rule cannot apply "
                    "at this width or operand-width signature."},
        "exhaustive": {"type": "boolean", "description": "True when the whole input space was checked, not sampled."},
        "proved": {"type": "boolean", "description": "True when every signature was proved (by the decision "
                   "procedure or exhaustively)."},
        "samples": {"type": "integer", "minimum": 0, "description": "Random samples checked."},
        "small_values": {"type": "integer", "minimum": 0,
                         "description": "Small-value (0..15) combinations checked on top of the samples."},
        "literal_values": {"type": "integer", "minimum": 0,
                           "description": "Assignments built from the rule's constants checked on top of the "
                           "samples."},
        "undefined": {"type": "integer", "minimum": 0,
                      "description": "Sampled assignments where both sides were undefined together (skipped)."},
        "description": {"type": "string", "description": "One-line human-readable summary of this check."},
        "reason": dict(NULLABLE_TEXT, description="Why the sides disagree, or why the rule does not apply; null "
                       "when they agree with no note."),
        "counterexample": {
            "type": ["array", "null"],
            "items": {
                "type": "object",
                "required": ["symbol", "value", "width"],
                "properties": {
                    "symbol": {"type": "string", "description": "Wildcard or literal variable name."},
                    "value": dict(NULLABLE_TEXT, description="Its value as a hex string (or a store(...) "
                                  "rendering); null when undefined."),
                    "width": dict(NULLABLE_INT, description="Width of this symbol in bits when it differs from the "
                                  "root width; null otherwise."),
                },
            },
            "description": "A counterexample assignment when the sides disagree; null when they agree.",
        },
        "lhs": dict(NULLABLE_TEXT, description="Value of the pattern side at the counterexample; null when none."),
        "rhs": dict(NULLABLE_TEXT, description="Value of the replacement side at the counterexample; null when "
                    "none."),
        "operand_widths": {"type": "array", "items": {"type": "integer", "minimum": 0},
                           "description": "Operand-width signature of a failure (bits per operand); empty when "
                           "equivalent."},
        "shift_mode": {"enum": ["saturate", "modulo", None],
                       "description": "Shift convention under which a failure showed (saturate or modulo); null "
                       "when not shift-related."},
        "spelling": dict(NULLABLE_TEXT, description="The pattern spelling that failed when it is not the rule's own "
                         "pattern; null otherwise."),
    },
}

RULE_RECORD_SCHEMA = {
    "type": "object",
    "required": ["index", "name", "text", "shrinking", "widths", "equivalent", "summary", "results"],
    "properties": {
        "index": {"type": "integer", "minimum": 0,
                  "description": "Zero-based position of the rule in the supplied list."},
        "name": {"type": "string", "description": "Rule name (rule_<n> when unnamed)."},
        "text": {"type": "string", "description": "Canonical text of the rule."},
        "shrinking": {"type": "boolean",
                      "description": "True when the replacement is no larger than the pattern (the rewrite engine "
                      "applies only shrinking rules)."},
        "widths": {"type": ["array", "null"], "items": {"type": "integer"},
                   "description": "The rule's own '@ widths' restriction in bits, or null when it has none (then "
                   "the default widths are checked)."},
        "equivalent": {"type": "boolean", "description": "True when both sides agreed at every checked width."},
        "summary": {"type": "string", "description": "One-line verdict across the checked widths."},
        "results": {"type": "array", "items": RESULT_SCHEMA,
                    "description": "Per-width verification result, one entry per checked width (ascending)."},
    },
}

VERIFY_DATA_SCHEMA = {
    "type": "object",
    "required": ["rules", "issues", "settings"],
    "properties": {
        "rules": dict(PAGE, properties={"items": {"type": "array", "items": RULE_RECORD_SCHEMA}}),
        "issues": {
            "type": "array",
            "maxItems": MAX_VERIFY_RULES,
            "items": {
                "type": "object",
                "required": ["index", "message", "text"],
                "properties": {
                    "index": {"type": "integer", "minimum": 0,
                              "description": "Zero-based position of the unparseable rule in the supplied list."},
                    "message": {"type": "string", "description": "Why the rule could not be parsed."},
                    "text": dict(NULLABLE_TEXT, description="The offending rule text; null when not available."),
                },
            },
        },
        "settings": {
            "type": "object",
            "required": ["samples", "seed", "default_widths"],
            "properties": {
                "samples": {"type": "integer", "minimum": MIN_SAMPLES, "maximum": MAX_SAMPLES,
                            "description": "Samples per signature used by the equivalence checker."},
                "seed": {"type": "integer", "minimum": 0, "maximum": MAX_SAFE_INT,
                         "description": "Seed of the deterministic sampler."},
                "default_widths": {"type": "array",
                                   "items": {"type": "integer", "minimum": 1, "maximum": MAX_WIDTH},
                                   "description": "Widths in bits checked for rules without their own '@ widths'."},
            },
        },
    },
}


def _result_record(result: Any) -> Dict[str, Any]:
    sizes = dict(result.symbol_widths)
    counterexample = None
    if result.counterexample is not None:
        counterexample = [
            {"symbol": name, "value": _hex_value(value), "width": sizes.get(name)}
            for name, value in result.counterexample
        ]
    failed = not result.equivalent
    return {
        "width": result.width,
        "equivalent": bool(result.equivalent),
        "vacuous": bool(result.vacuous),
        "exhaustive": bool(result.exhaustive),
        "proved": bool(result.proved),
        "samples": result.samples,
        "small_values": result.small,
        "literal_values": result.literal,
        "undefined": result.undefined,
        "description": result.describe(),
        "reason": result.reason or None,
        "counterexample": counterexample,
        "lhs": _hex_value(result.lhs) if failed and result.counterexample is not None else None,
        "rhs": _hex_value(result.rhs) if failed and result.counterexample is not None else None,
        "operand_widths": list(result.operand_widths),
        "shift_mode": result.shift_mode or None,
        "spelling": result.spelling or None,
    }


def _verify_rules(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    ruleset = ctx.import_core(PLUGIN_ID, PACKAGE, "ruleset")
    equivalence = ctx.import_core(PLUGIN_ID, PACKAGE, "equivalence")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    samples = args.get("samples")
    if samples is None:
        samples = ctx.import_core(PLUGIN_ID, PACKAGE, "config").DEFAULT_SAMPLES
    seed = args["seed"]
    default_widths = tuple(sorted(set(args["widths"]))) if "widths" in args else tuple(equivalence.DEFAULT_WIDTHS)
    try:
        parsed = ruleset.parse_rule_list(args["rules"], "arguments", prefix="rule")
    except errors.IlRewriteError as exc:  # defensive: the schema already guarantees a list of strings
        raise InputError(f"the rules cannot be read: {exc}") from None
    issues = [{"index": issue.line - 1, "message": issue.message, "text": issue.text or None}
              for issue in parsed.issues]
    if not parsed.entries and issues:
        raise InputError(
            f"none of the supplied rules can be parsed; rule {issues[0]['index']}: {issues[0]['message']}",
            details={"issues": issues[:MAX_ISSUES]},
        )
    warnings: List[str] = []
    if issues:
        warnings.append(f"{len(issues)} of the supplied rules could not be parsed and were not verified (see issues)")
    if not parsed.entries:
        warnings.append("the supplied rules hold only blank lines and comments; nothing was verified")
    page = ctx.page(list(parsed.entries), args["offset"], args["limit"])  # verification is costly: page first
    probe = _stop_probe(ctx)
    records: List[Dict[str, Any]] = []
    for entry in page["items"]:
        if ctx.should_stop():
            break
        rule = entry.rule
        widths = rule.widths or default_widths  # as build_rule_set: a rule's own @ widths win
        results: Dict[int, Any] = {}
        try:
            for width in widths:  # one width at a time, so the call can stop between widths
                if ctx.should_stop():
                    raise _Stopped()
                results.update(equivalence.verify_rule_widths(rule, (width,), samples, seed, prover=probe,
                                                              should_stop=ctx.should_stop))
        except (_Stopped, errors.VerificationStoppedError):
            break  # as the plugin's Verify command: the rule in progress has no verdict and is not reported
        except errors.IlRewriteError as exc:  # defensive: arguments are range-checked by the schema
            raise InputError(f"rule {rule.name} cannot be verified: {exc}") from None
        ordered = [results[width] for width in sorted(results)]
        failure = next((item for item in ordered if not item.equivalent), None)
        records.append({
            "index": entry.line - 1,
            "name": rule.name,
            "text": rule.text,
            "shrinking": bool(rule.shrinking),
            "widths": list(rule.widths) if rule.widths is not None else None,
            "equivalent": failure is None,
            "summary": failure.describe() if failure is not None else (
                "equivalent at every checked width" if any(not item.vacuous for item in ordered)
                else "does not apply at any checked width"),
            "results": [_result_record(item) for item in ordered],
        })
    if len(records) < len(page["items"]):  # stopped at the time limit (or cancelled) part-way through the page
        if not records:
            raise _Stopped()  # nothing to report yet: answer timeout or cancelled
        end = page["offset"] + len(records)
        ctx.mark_truncated(f"verification stopped at the time limit after {len(records)} of the "
                           f"{len(page['items'])} requested rules; continue with offset={end}")
        page.update(returned=len(records), truncated=True, next_offset=end)
    page["items"] = records
    page = _fit(ctx, page, VERIFY_SHARE, "rules")
    records = page["items"]
    if any(not record["equivalent"] for record in records):
        warnings.append("at least one rule is NOT equivalent; the plugin would reject it (see summary)")
    data = {
        "rules": page,
        "issues": issues,
        "settings": {"samples": samples, "seed": seed, "default_widths": list(default_widths)},
    }
    return ToolResult(data, warnings=warnings)


# ---------------------------------------------------------------------------
# il-rewrite-rules.find_simplifications: Binary Ninja text -> core expression
# ---------------------------------------------------------------------------

def _span(text: str, tokens: Sequence[Any], index: int) -> Tuple[int, int]:
    """Start and end offsets of ``tokens[index]`` in ``text`` (the end excludes trailing blanks)."""
    start = tokens[index].pos
    end = tokens[index + 1].pos if index + 1 < len(tokens) else len(text)
    return start, start + len(text[start:end].rstrip())


def _quote(name: str) -> str:
    return '"' + name.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _normalize(lexer: Any, pattern: Any, text: str) -> Tuple[str, Optional[str]]:
    """Map Binary Ninja MLIL statement text onto the core's expression syntax.

    Returns ``(expression text, destination)``.  Only spellings with an exact equivalent are rewritten:

    * ``dest = value`` (MLIL_SET_VAR) -> ``value``; ``return value`` -> ``value``;
      ``if (cond) then ... else ...`` -> ``(cond)``;
    * ``&name`` and ``&name.field`` (MLIL_ADDRESS_OF) -> ``opaque("&name")``, the leaf the plugin's converter
      builds;
    * ``(expr).d`` and ``name.d`` (MLIL_LOW_PART, size letters b w d q t o) -> ``low.d(expr)``.

    Raises the core's ParseError when the text cannot even be tokenized.
    """
    tokens = lexer.tokenize(text)
    first, last = 0, len(tokens) - 1  # the last token is always eof
    destination = None

    def is_op(index: int, value: str) -> bool:
        return first <= index < last and tokens[index].kind == "op" and tokens[index].text == value

    def is_ident(index: int, value: Optional[str] = None) -> bool:
        return (first <= index < last and tokens[index].kind in ("ident", "qident")
                and (value is None or tokens[index].text == value))

    if last >= 3 and is_ident(0) and is_op(1, "="):
        destination = text[tokens[0].pos:tokens[1].pos].strip()
        first = 2
    elif last >= 2 and is_ident(0, "return"):
        first = 1
    elif last >= 2 and is_ident(0, "if"):
        depth = 0
        for index in range(1, last):
            token = tokens[index]
            if token.kind == "op" and token.text in "([{":
                depth += 1
            elif token.kind == "op" and token.text in ")]}":
                depth -= 1
            elif depth == 0 and token.kind == "ident" and token.text == "then":
                first, last = 1, index
                break
    sizes = pattern.SIZE_LETTERS
    edits: List[Tuple[int, int, str]] = []
    consumed = set()
    for index in range(first, last):
        token = tokens[index]
        if (token.kind == "op" and token.text == "&" and is_ident(index + 1)
                and (index == first or (tokens[index - 1].kind == "op" and tokens[index - 1].text not in (")", "]")))):
            name_start, name_end = _span(text, tokens, index + 1)
            tail = index + 1
            while is_op(tail + 1, ".") and is_ident(tail + 2):  # &var.field: the address of a member
                tail += 2
                name_end = _span(text, tokens, tail)[1]
            edits.append((token.pos, name_end, "opaque(" + _quote("&" + text[name_start:name_end]) + ")"))
            consumed.update(range(index + 1, tail + 1))
        elif (token.kind == "op" and token.text == ")" and is_op(index + 1, ".") and is_ident(index + 2)
              and tokens[index + 2].text in sizes and not is_op(index + 3, "(")):
            depth, opening = 0, None
            for back in range(index, first - 1, -1):
                if tokens[back].kind == "op" and tokens[back].text == ")":
                    depth += 1
                elif tokens[back].kind == "op" and tokens[back].text == "(":
                    depth -= 1
                    if depth == 0:
                        opening = back
                        break
            grouping = opening is not None and (
                opening == first or tokens[opening - 1].kind not in ("ident", "qident")
                and not (tokens[opening - 1].kind == "op" and tokens[opening - 1].text in (")", "]")))
            if grouping:
                edits.append((tokens[opening].pos, tokens[opening].pos, f"low.{tokens[index + 2].text}"))
                edits.append((tokens[index].pos + 1, _span(text, tokens, index + 2)[1], ""))
        elif (token.kind in ("ident", "qident") and index not in consumed and is_op(index + 1, ".")
              and is_ident(index + 2) and tokens[index + 2].text in sizes and not is_op(index + 3, "(")
              and token.text not in pattern.FUNCTION_NAMES and not is_op(index - 1, ".")):
            start, end = _span(text, tokens, index)
            edits.append((start, _span(text, tokens, index + 2)[1],
                          f"low.{tokens[index + 2].text}({text[start:end]})"))
    begin = tokens[first].pos
    finish = tokens[last].pos
    body = text[:finish]
    for start, end, replacement in sorted(edits, key=lambda item: (item[0], item[1]), reverse=True):
        body = body[:start] + replacement + body[end:]
        finish += len(replacement) - (end - start)
    return body[begin:finish].strip(), destination


class _Sizer:
    """Gives width-less nodes of a parsed expression the width of their context.

    Binary Ninja knows the size of every IL node; its text shows few of them.  The caller supplies the width
    of the expression (``width``), and each node without an explicit width takes the width its position
    implies under the core's width discipline (equivalence.forced_width): operands of arithmetic, bitwise
    and shift operations and of ``~``/``-`` share their parent's width; both operands of a comparison share
    one width (an explicit width inside, else the context); a load without a size takes the context's size.
    Free positions (operands of sx/zx/low/bool_to_int, addresses, call arguments) take only a width written
    in the text -- or ``address_width`` for addresses and call targets -- and are otherwise left unknown, so
    the soundness guard keeps rules that need them from firing.
    """

    def __init__(self, expr_module: Any, forced_width: Any, address_width: int) -> None:
        self.m = expr_module
        self.forced_width = forced_width
        self.address_width = address_width
        self.unfit_constants = 0

    def fill(self, node: Any, ctx: int) -> Any:
        m = self.m
        if isinstance(node, m.Var):
            return m.Var(node.name, ctx) if not node.width and ctx else node
        if isinstance(node, m.Const):
            if node.width or not ctx:
                return node
            if not -(1 << (ctx - 1)) <= node.value < (1 << ctx):
                self.unfit_constants += 1
            return m.Const(node.value, ctx)
        if isinstance(node, m.Opaque):
            return m.Opaque(node.text, ctx, node.tag) if not node.width and ctx else node
        if isinstance(node, m.BinOp):
            if node.op in m.COMPARISON_OPS:
                own = node.width or self.forced_width(node) or ctx
            else:
                own = node.width or ctx or self.forced_width(node)
            return m.BinOp(node.op, self.fill(node.left, own), self.fill(node.right, own), own)
        if isinstance(node, m.UnaryOp):
            own = node.width or ctx or self.forced_width(node)
            inner = 0 if node.op in m.FREE_OPERAND_OPS else own
            return m.UnaryOp(node.op, self.fill(node.expr, inner), own)
        if isinstance(node, m.Load):
            return m.Load(self.fill(node.addr, self.address_width), node.size or self._size(ctx))
        if isinstance(node, m.Store):
            size = node.size or self._size(ctx)
            return m.Store(self.fill(node.addr, self.address_width), self.fill(node.value, size * 8), size)
        if isinstance(node, m.Call):
            return m.Call(self.fill(node.target, self.address_width), [self.fill(arg, 0) for arg in node.args])
        if isinstance(node, m.Phi):
            own = node.width or ctx
            return m.Phi([self.fill(item, own) for item in node.vars])
        return node  # pragma: no cover - parse_expr builds no other node types

    @staticmethod
    def _size(ctx: int) -> int:
        return ctx // 8 if ctx and ctx % 8 == 0 and ctx // 8 <= MAX_LOAD_SIZE else 0

    def unsized(self, expr: Any) -> int:
        """Nodes whose width stayed unknown."""
        m = self.m
        count = 0
        for node in m.iter_nodes(expr):
            if isinstance(node, m.Load):
                count += not node.size
            elif isinstance(node, (m.Var, m.Const, m.Opaque, m.BinOp, m.UnaryOp)):
                count += not node.width
        return count


FUNCTION_REF = {
    "type": ["object", "null"],
    "required": ["address", "name"],
    "properties": {
        "address": dict(HEX, description="Start address of the containing function."),
        "name": dict(NULLABLE_TEXT, description="Name of the containing function; null when it was not supplied."),
    },
}

STEP_SCHEMA = {
    "type": "object",
    "required": ["rule", "before", "after"],
    "properties": {
        "rule": {"type": "string", "description": "Name of the rule applied at this step."},
        "before": {"type": "string", "description": "The expression before this step."},
        "after": {"type": "string", "description": "The expression after this step."},
    },
}

FINDING_FIELDS = ("index", "address", "function", "destination", "before", "after", "after_with_widths", "rules",
                  "steps", "steps_total", "nodes_before", "nodes_after", "complete", "stop_reason")

FINDING_SCHEMA = {
    "type": "object",
    "required": list(FINDING_FIELDS),
    "properties": {
        "index": {"type": "integer", "minimum": 0,
                  "description": "Zero-based position of the expression in the supplied list."},
        "address": dict(HEX, description="Address of the IL instruction the expression came from."),
        "function": FUNCTION_REF,
        "destination": dict(NULLABLE_TEXT, description="Assignment destination recovered from the statement (e.g. "
                            "the register in 'rax = ...'); null when it had none."),
        "before": {"type": "string", "description": "The expression as parsed, before simplification."},
        "after": {"type": "string", "description": "The simplified expression."},
        "after_with_widths": {"type": "string",
                              "description": "The simplified expression with explicit node widths."},
        "rules": {"type": "array", "maxItems": MAX_RULES_PER_FINDING, "items": {"type": "string"},
                  "description": f"Names of the rules applied (cut at {MAX_RULES_PER_FINDING})."},
        "steps": {"type": "array", "maxItems": MAX_STEPS_SHOWN, "items": STEP_SCHEMA,
                  "description": f"The rewrite steps in order (cut at {MAX_STEPS_SHOWN}; steps_total is the complete "
                  "count)."},
        "steps_total": {"type": "integer", "minimum": 0,
                        "description": "Total rewrite steps taken (complete count)."},
        "nodes_before": {"type": "integer", "minimum": 0,
                         "description": "Node count of the expression before simplification."},
        "nodes_after": {"type": "integer", "minimum": 0,
                        "description": "Node count of the simplified expression."},
        "complete": {"type": "boolean",
                     "description": "True when simplification reached a fixpoint; false when a rewrite limit stopped "
                     "it early (stop_reason says which)."},
        "stop_reason": {"type": "string",
                        "description": "Why the rewrite engine stopped: 'fixpoint' when nothing more applies, else a "
                        "limit such as the iteration cap."},
    },
}

USER_RULE_OUT = {
    "type": "object",
    "required": ["index", "name", "text", "verified"],
    "properties": {
        "index": {"type": "integer", "minimum": 0,
                  "description": "Zero-based position of the rule in the supplied user rules."},
        "name": {"type": "string", "description": "Rule name (user_<n> when unnamed)."},
        "text": {"type": "string", "description": "Canonical rule text (may be clipped with a trailing '...')."},
        "verified": {"type": "boolean", "description": "True when the rule passed equivalence verification."},
    },
}

REJECTED_RULE_OUT = {
    "type": "object",
    "required": ["index", "message", "text"],
    "properties": {
        "index": dict(NULLABLE_INT, description="Zero-based position of the rejected rule; null when not tied to a "
                      "line."),
        "message": {"type": "string", "description": "Why the rule was rejected."},
        "text": dict(NULLABLE_TEXT, description="The offending rule text; null when not available."),
    },
}

BLOCKED_USE_OUT = {
    "type": "object",
    "required": ["rule", "width", "operand_widths", "reason"],
    "properties": {
        "rule": {"type": "string", "description": "Name of the rule whose use was blocked."},
        "width": {"type": "integer", "minimum": 0,
                  "description": "Root width in bits at which the use was blocked (0 when the width was unknown)."},
        "operand_widths": {"type": "array", "items": {"type": "integer", "minimum": 0},
                           "description": "Operand-width signature at the blocked use (bits per operand)."},
        "reason": {"type": "string", "description": "Why the soundness guard blocked this use."},
    },
}

FIND_DATA_SCHEMA = {
    "type": "object",
    "required": ["findings", "issues", "expressions", "rules", "settings"],
    "properties": {
        "findings": dict(PAGE, properties={"items": {"type": "array", "items": FINDING_SCHEMA}}),
        "issues": {
            "type": "array",
            "maxItems": MAX_ISSUES,
            "items": {
                "type": "object",
                "required": ["index", "address", "text", "parsed_text", "message"],
                "properties": {
                    "index": {"type": "integer", "minimum": 0,
                              "description": "Zero-based position of the expression in the supplied list."},
                    "address": dict(HEX, description="Address of the IL instruction."),
                    "text": {"type": "string", "description": "The supplied expression text (may be clipped)."},
                    "parsed_text": dict(NULLABLE_TEXT, description="The text after normalization when it differs "
                                        "from the supplied text; null otherwise."),
                    "message": {"type": "string", "description": "Why the expression could not be analysed."},
                },
            },
        },
        "expressions": {
            "type": "object",
            "required": ["supplied", "parsed", "simplified", "unchanged", "rejected", "failed", "unsized_nodes"],
            "properties": {
                "supplied": {"type": "integer", "minimum": 0, "description": "Expressions supplied."},
                "parsed": {"type": "integer", "minimum": 0, "description": "Expressions that parsed successfully."},
                "simplified": {"type": "integer", "minimum": 0,
                               "description": "Expressions that changed (a finding was produced)."},
                "unchanged": {"type": "integer", "minimum": 0,
                              "description": "Expressions that parsed but did not simplify."},
                "rejected": {"type": "integer", "minimum": 0,
                             "description": "Expressions rejected before simplification (see issues)."},
                "failed": {"type": "integer", "minimum": 0,
                           "description": "Expressions the rewrite engine failed on (see issues)."},
                "unsized_nodes": {"type": "integer", "minimum": 0,
                                  "description": "Parsed nodes whose width stayed unknown (some rules cannot fire "
                                  "there)."},
            },
        },
        "rules": {
            "type": "object",
            "required": ["active", "packs", "user_rules", "rejected", "blocked"],
            "properties": {
                "active": {"type": "integer", "minimum": 0,
                           "description": "Number of rules in the active rule set."},
                "packs": {"type": "array", "maxItems": MAX_PACKS, "items": {"type": "string"},
                          "description": "Bundled rule packs used, in order."},
                "user_rules": {"type": "array", "maxItems": MAX_USER_RULES, "items": USER_RULE_OUT,
                               "description": "User rules accepted into the rule set."},
                "rejected": {"type": "array", "maxItems": MAX_USER_RULES, "items": REJECTED_RULE_OUT,
                             "description": "User rules that were rejected (not added)."},
                "blocked": {"type": "array", "maxItems": MAX_BLOCKED, "items": BLOCKED_USE_OUT,
                            "description": f"Rule uses the soundness guard blocked (cut at {MAX_BLOCKED})."},
            },
        },
        "settings": {
            "type": "object",
            "required": ["fold_constants", "verify_rules", "samples", "max_iterations", "address_width"],
            "properties": {
                "fold_constants": {"type": "boolean", "description": "Whether constant folding was enabled."},
                "verify_rules": {"type": "boolean",
                                 "description": "Whether user rules were verified before use."},
                "samples": {"type": "integer", "minimum": MIN_SAMPLES, "maximum": MAX_SAMPLES,
                            "description": "Samples per signature used when verifying user rules."},
                "max_iterations": {"type": "integer", "minimum": 1, "maximum": MAX_ITERATIONS,
                                   "description": "Rewrite-round cap per expression."},
                "address_width": dict(NULLABLE_INT, description="Pointer width in bits applied to addresses and "
                                      "call targets; null when left unknown."),
            },
        },
    },
}


def _find_simplifications(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    core = ctx.import_core(PLUGIN_ID, PACKAGE)  # re-exports RewriteEngine, format_expr, parse_expr, errors
    rule_packs = ctx.import_core(PLUGIN_ID, PACKAGE, "rule_packs")
    ruleset = ctx.import_core(PLUGIN_ID, PACKAGE, "ruleset")
    expr_module = ctx.import_core(PLUGIN_ID, PACKAGE, "expr")
    pattern = ctx.import_core(PLUGIN_ID, PACKAGE, "pattern")
    lexer = ctx.import_core(PLUGIN_ID, PACKAGE, "lexer")
    canonical = ctx.import_core(PLUGIN_ID, PACKAGE, "canonical")
    equivalence = ctx.import_core(PLUGIN_ID, PACKAGE, "equivalence")
    defaults = ctx.import_core(PLUGIN_ID, PACKAGE, "config").EngineConfig()

    analysis = args["analysis"]
    packs = _resolve_packs(rule_packs, args.get("packs"))
    user_rules = list(args["rules"])
    verify = args["verify_rules"]
    fold = args["fold_constants"]
    samples = args.get("samples", defaults.samples)
    max_iterations = args.get("max_iterations", defaults.max_iterations)
    address_width = args.get("address_width", 0)
    normalize = args["normalize"]
    names = {parse_address(item["address"], "function address"): item["name"]
             for item in analysis.get("functions", [])}

    # The rule set, guard and engine exactly as the plugin's compile_rules builds them.  No SMT back end (the
    # optional z3 prover lives outside the pure core): the prover slot holds only the stop probe, which
    # proves nothing and leaves every result as without a prover.
    probe = _stop_probe(ctx)
    try:
        rule_set = ruleset.build_rule_set(packs, user_rules, None, verify=verify, samples=samples, prover=probe,
                                          should_stop=ctx.should_stop)
        guard = ruleset.make_guard(rule_set, samples, prover=probe)
        engine = core.RewriteEngine(rule_set.rules, fold_constants=fold, guard=guard)
    except core.IlRewriteError as exc:  # defensive: inputs are validated by the schema
        raise InputError(f"the rule set cannot be built: {exc}") from None
    ctx.check()

    sizer = _Sizer(expr_module, equivalence.forced_width, address_width)
    findings: List[Dict[str, Any]] = []
    issues: List[Dict[str, Any]] = []
    counts = {"supplied": len(analysis["expressions"]), "parsed": 0, "simplified": 0, "unchanged": 0,
              "rejected": 0, "failed": 0, "unsized_nodes": 0}
    for index, item in enumerate(analysis["expressions"]):
        ctx.check()
        address = parse_address(item["address"], f"expressions[{index}].address")
        text = item["text"]
        parsed_text, destination = text, None

        def reject(message: str, kind: str = "rejected") -> None:
            counts[kind] += 1
            if len(issues) < MAX_ISSUES:
                issues.append({"index": index, "address": hex_address(address), "text": _clip(text),
                               "parsed_text": _clip(parsed_text) if parsed_text != text else None,
                               "message": _clip(message)})

        try:
            if normalize:
                parsed_text, destination = _normalize(lexer, pattern, text)
            parsed = core.parse_expr(parsed_text)
            expr = sizer.fill(parsed, item["width"])
        except core.IlRewriteError as exc:
            message = str(exc)
            if "'.'" in message or "':'" in message:
                message += ("; variable fields such as rcx.ecx or var_18:4.d are not part of the rule syntax: "
                            "write low.d(rcx) for a low part or opaque(\"rcx.ecx\") for an unmodelled value")
            elif "unexpected '&'" in message:
                message += "; write opaque(\"&name\") for an address-of"
            reject(message)
            continue
        if not canonical.is_consistent(expr):
            reject(f"the widths written in the text disagree with each other or with width {item['width']}; "
                   "write explicit widths only where they differ from the expression's width")
            continue
        counts["parsed"] += 1
        counts["unsized_nodes"] += sizer.unsized(expr)
        try:
            result = engine.simplify(expr, max_iterations)
        except core.IlRewriteError as exc:  # the plugin counts these as analysis errors and moves on
            reject(f"the rewrite engine failed on this expression: {exc}", "failed")
            continue
        if not result.changed:
            counts["unchanged"] += 1
            continue
        counts["simplified"] += 1
        function = item.get("function")
        function_address = parse_address(function, f"expressions[{index}].function") if function is not None else None
        steps = [{"rule": step.rule, "before": core.format_expr(step.before), "after": core.format_expr(step.after)}
                 for step in result.steps[:MAX_STEPS_SHOWN]]
        findings.append({
            "index": index,
            "address": hex_address(address),
            "function": None if function_address is None else {
                "address": hex_address(function_address), "name": names.get(function_address)},
            "destination": destination,
            "before": core.format_expr(expr),
            "after": core.format_expr(result.expr),
            "after_with_widths": core.format_expr(result.expr, widths=True),
            "rules": list(result.rules_applied)[:MAX_RULES_PER_FINDING],
            "steps": steps,
            "steps_total": len(result.steps),
            "nodes_before": expr.node_count,
            "nodes_after": result.expr.node_count,
            "complete": result.reason == "fixpoint",
            "stop_reason": result.reason,
        })

    warnings: List[str] = []
    if counts["parsed"] == 0 and counts["supplied"] > 0:
        first = issues[0]
        raise InputError(
            f"none of the supplied expressions can be analysed; expression {first['index']}: {first['message']}",
            details={"issues": issues},
        )
    if counts["rejected"] or counts["failed"]:
        warnings.append(f"{counts['rejected'] + counts['failed']} of {counts['supplied']} expressions were not "
                        "analysed (see issues); they are not evidence that nothing simplifies there")
    if len(issues) < counts["rejected"] + counts["failed"]:
        ctx.mark_truncated(f"only the first {MAX_ISSUES} issues are listed")
    if counts["unsized_nodes"]:
        warnings.append(f"{counts['unsized_nodes']} nodes have no known width (operands of sx/zx/low, addresses or "
                        "call arguments without an explicit width such as eax::32, or address_width); rules that "
                        "need their width do not fire there")
    if sizer.unfit_constants:
        warnings.append(f"{sizer.unfit_constants} constants do not fit the width of their position and were "
                        "reduced modulo 2**width; check the widths supplied")
    if not rule_set.rules:
        warnings.append("no rules are active (no packs selected and no rule accepted)"
                        + ("; only constant folding ran" if fold else "; nothing can simplify"))
    incomplete = sum(1 for finding in findings if not finding["complete"])
    if incomplete:
        warnings.append(f"{incomplete} expressions stopped before a fixpoint (a rewrite limit was reached); "
                        "their 'after' is simplified but maybe not fully")
    if counts["supplied"] and not findings:
        warnings.append("no simplification was found in the supplied expressions with the active rules")

    blocked = guard.blocked()
    if len(blocked) > MAX_BLOCKED:
        ctx.mark_truncated(f"only the first {MAX_BLOCKED} of {len(blocked)} blocked rule uses are listed")
    rules_data = {
        "active": len(rule_set.rules),
        "packs": list(packs),
        "user_rules": [{"index": entry.line - 1, "name": entry.rule.name, "text": _clip(entry.rule.text),
                        "verified": bool(entry.verified)} for entry in rule_set.user_entries],
        "rejected": [{"index": issue.line - 1 if issue.line else None, "message": issue.message,
                      "text": issue.text or None} for issue in rule_set.issues][:MAX_USER_RULES],
        "blocked": [{"rule": use.rule, "width": use.width, "operand_widths": list(use.operand_widths),
                     "reason": use.reason} for use in blocked[:MAX_BLOCKED]],
    }
    if rule_set.issues:
        warnings.append(f"{len(rule_set.issues)} supplied rules were rejected (see rules.rejected)")
    data = {
        "findings": _fit(ctx, ctx.page(findings, args["offset"], args["limit"]), FINDINGS_SHARE, "findings"),
        "issues": issues,
        "expressions": counts,
        "rules": rules_data,
        "settings": {"fold_constants": fold, "verify_rules": verify, "samples": samples,
                     "max_iterations": max_iterations, "address_width": address_width or None},
    }
    return ToolResult(data, warnings=warnings)


# ---------------------------------------------------------------------------
# tool specifications
# ---------------------------------------------------------------------------

PACKS_ARGUMENT = {
    "type": "array",
    "maxItems": MAX_PACKS,
    "items": PACK_NAME,
    "description": "Bundled rule packs to use, in order (default: the plugin's default packs, opaque_predicates "
    "and mba_identities; [] for none). il-rewrite-rules.list_rules lists them.",
}

SAMPLES_ARGUMENT = {
    "type": "integer",
    "minimum": MIN_SAMPLES,
    "maximum": MAX_SAMPLES,
    "description": "Random samples per width and operand-width signature for the equivalence checker "
    f"({MIN_SAMPLES}-{MAX_SAMPLES}; default: the plugin's 2000). Small input spaces are checked exhaustively.",
}

EXPRESSION_ITEM = object_schema(
    {
        "address": address_schema("Address of the IL instruction (bn_il_search 'va', or the address get_il shows)."),
        "text": {
            "type": "string",
            "minLength": 1,
            "maxLength": MAX_TEXT_LENGTH,
            "description": "The MLIL statement or value expression as Binary Ninja prints it (get_il view=mlil, or "
            "bn_il_search 'statement'), for example 'rax_1 = (rdi ^ rsi) + ((rdi & rsi) << 1)'. Accepted: "
            "'dest = value', 'return value', 'if (cond) then ...', stores '[addr].d = value', and the rule "
            "syntax (signedness explicit: s< u< s>> u>> s/ u/ s% u%; loads [addr].q; sx.q(e) zx.d(e) low.b(e); "
            "e::32 for an explicit width). '&var' and '&var.field' become opaque(\"&var\"), and '(e).d' / "
            "'name.d' become low.d(e). Text the syntax cannot express is reported in issues, never guessed.",
        },
        "width": {
            "type": "integer",
            "minimum": 1,
            "maximum": MAX_WIDTH,
            "description": "Width in bits of the value (Binary Ninja's IL size * 8): for 'rax_1 = ...' the "
            "destination's width (64 for rax, 32 for eax); for a store the stored size; for a comparison the "
            "width of its operands. Nodes without an explicit width take it from their position.",
        },
        "function": address_schema("Optional start address of the containing function (bn_il_search "
                                   "'function_start')."),
    },
    ["address", "text", "width"],
)

FIND_ANALYSIS_SCHEMA = object_schema(
    {
        "expressions": {
            "type": "array",
            "minItems": 1,
            "maxItems": MAX_EXPRESSIONS,
            "description": "MLIL expressions to simplify, one {address, text, width, function?} per IL "
            "statement. From Binary Ninja: bn_il_search (il=mlil; text_regex, operation or function filters) "
            "gives va, function_start and statement per match; get_il (view=mlil) gives a function's statements. "
            "Take the width from the destination register or the IL size.",
            "items": EXPRESSION_ITEM,
        },
        "functions": {
            "type": "array",
            "maxItems": MAX_FUNCTIONS,
            "description": "Optional {address, name} pairs from bn_functions, used to label the findings.",
            "items": object_schema(
                {
                    "address": address_schema("Function start address."),
                    "name": {"type": "string", "maxLength": 1024, "description": "Function name."},
                },
                ["address", "name"],
            ),
        },
    },
    ["expressions"],
    description="MLIL expressions obtained from Binary Ninja.",
)

TOOLS = [
    define_tool(
        name="il-rewrite-rules.list_rules",
        title="List the bundled rewrite rule packs",
        description=(
            "List the rule packs bundled with IL Rewrite Rules (opaque predicates, mixed boolean-arithmetic "
            "identities, algebraic identities...). Returns each pack's description, whether the plugin enables it "
            "by default, and its rules with their canonical text, whether each is shrinking, and any width "
            "restriction."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {"packs": dict(PACKS_ARGUMENT, description="Packs to list (default: every bundled pack).")},
            [],
        ),
        impl=_list_rules,
        data_schema=LIST_DATA_SCHEMA,
    ),
    define_tool(
        name="il-rewrite-rules.verify_rules",
        title="Verify rewrite rules for equivalence",
        description=(
            "Parse simplification rules written in the IL Rewrite Rules language, such as "
            "'(?x ^ ?y) + 2*(?x & ?y) => ?x + ?y', and check each with the plugin's equivalence checker at each "
            "width (the rule's own '@ widths', else 8/16/32/64) and each operand-width signature: exhaustively "
            "where the input space is small, else on random, corner-case, small-value and constant-derived "
            "samples. Returns per rule and width whether both sides agree, how it was checked, and a "
            "counterexample when they do not; rules that do not parse are listed in issues. Results are paged."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "rules": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": MAX_VERIFY_RULES,
                    "items": RULE_TEXT,
                    "description": "Rules, one per item: [name:] pattern => replacement [where conditions] "
                    "[@ widths]. Unnamed rules are called rule_<n> (n counted from 1). Blank items and items "
                    "starting with # are skipped.",
                },
                "widths": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 8,
                    "items": {"type": "integer", "minimum": 1, "maximum": MAX_WIDTH},
                    "description": "Widths in bits to check rules that have no '@ widths' of their own "
                    "(default 8, 16, 32, 64).",
                },
                "samples": SAMPLES_ARGUMENT,
                "seed": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": MAX_SAFE_INT,
                    "default": 0,
                    "description": "Seed of the deterministic sampler (default 0, as the plugin).",
                },
                "offset": offset_schema("Index of the first parsed rule to verify and return."),
                "limit": limit_schema(16, 64, "Most rules to verify in this call (default 16, at most 64)."),
            },
            ["rules"],
        ),
        impl=_stoppable(_verify_rules),
        data_schema=VERIFY_DATA_SCHEMA,
    ),
    define_tool(
        name="il-rewrite-rules.find_simplifications",
        title="Find simplifications in MLIL expressions",
        description=(
            "Simplify MLIL expressions copied from Binary Ninja with the IL Rewrite Rules engine: bundled packs "
            "(opaque predicates, mixed boolean-arithmetic identities...) plus optional user rules, which are "
            "verified first and guarded at every width they fire at, as in the plugin's Find Simplifications "
            "command. Returns, for each expression that changed, the simplified form, the rules applied and the "
            "rewrite steps (paged); expressions that cannot be parsed are listed in issues with the reason; and "
            "the active, rejected and blocked rules. Nothing in the binary is changed."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["bn_il_search", "get_il", "bn_functions"],
        input_schema=object_schema(
            {
                "analysis": FIND_ANALYSIS_SCHEMA,
                "packs": PACKS_ARGUMENT,
                "rules": {
                    "type": "array",
                    "maxItems": MAX_USER_RULES,
                    "items": RULE_TEXT,
                    "default": [],
                    "description": "Additional user rules (one per item), used after the packs; unnamed rules "
                    "are called user_<n>. They are verified first unless verify_rules is false.",
                },
                "verify_rules": {
                    "type": "boolean",
                    "default": True,
                    "description": "Verify user rules for equivalence and drop those that fail (default true, the "
                    "plugin's verifyUserRules setting). False lets them fire unchecked.",
                },
                "fold_constants": {
                    "type": "boolean",
                    "default": True,
                    "description": "Fold operations on constants (default true, the plugin's foldConstants).",
                },
                "samples": SAMPLES_ARGUMENT,
                "max_iterations": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_ITERATIONS,
                    "description": "Most rewrite rounds per expression (default: the plugin's 100).",
                },
                "address_width": {
                    "type": "integer",
                    "enum": [16, 32, 64],
                    "description": "Pointer width in bits, given to load/store addresses and call targets that "
                    "have no explicit width (default: left unknown).",
                },
                "normalize": {
                    "type": "boolean",
                    "default": True,
                    "description": "Accept Binary Ninja statement forms and spellings (dest = ..., return, if, "
                    "&var, (e).d) as described for analysis.expressions[].text (default true). False parses the "
                    "text strictly in the rule syntax.",
                },
                "offset": offset_schema("Index of the first finding to return."),
                "limit": limit_schema(100, 1000, "Most findings to return (default 100)."),
            },
            ["analysis"],
        ),
        impl=_stoppable(_find_simplifications),
        data_schema=FIND_DATA_SCHEMA,
    ),
]
