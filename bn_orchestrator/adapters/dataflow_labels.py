"""Adapter for the dataflow-labels plugin (Dataflow Labels): a bn_analysis tool and a none tool.

The plugin propagates user-defined labels (taint) forward over MLIL SSA and reports where labeled data
reaches a sink.  Its core consumes a program model built from Binary Ninja's MLIL SSA -- one definition
per SSA variable, the call sites with their argument variables, and the analysed functions -- which no
byte-level parser can produce.  So:

* ``dataflow-labels.scan`` (``bn_analysis``) takes that model from the caller (the shape the plugin's
  ``bn_adapter.extract_program`` builds inside Binary Ninja), runs the same core entry point as the plugin
  (``analysis.analyze`` with a ``rules.RuleSet``, manual sources and sinks and an ``engine.Budget``) and
  returns the sink alerts with their source-to-sink traces, the labeled variables and the run statistics.
* ``dataflow-labels.parse_rules`` (``none``) validates a rules document with the core's strict parser, or
  returns the built-in rules, in the canonical form ``scan`` accepts.

Nothing here derives IL or SSA from file bytes.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Tuple

from ..errors import InputError, InternalError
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

PLUGIN_ID = "dataflow-labels"
PACKAGE = "dataflow_labels"

# Bounds of the supplied program model: what a model can relay in one call, far below the core's limits.
MAX_FUNCTIONS = 2_000
MAX_DEFINITIONS = 50_000
MAX_CALL_SITES = 20_000
MAX_CONTENTS = 50_000
MAX_MANUAL = 1_000
MAX_INDEX = 1023  # dataflow_labels.core.models.MAX_INDEX
MAX_OPERANDS = 4096  # models.MAX_OPERANDS
MAX_ARGS = 256  # models.MAX_ARGS
MAX_ARG_VARS = 256  # models.MAX_ARG_VARS
MAX_OUTPUTS = 64  # models.MAX_OUTPUTS
MAX_RULE_INDICES = 64  # sinks.MAX_RULE_INDICES
MAX_LABELS = 256  # rules.MAX_LABELS_PER_RULESET
MAX_RULES_PER_SECTION = 4096  # rules.MAX_RULES_PER_SECTION
MAX_TRACES_PER_ALERT = 4  # analysis.MAX_TRACES_PER_ALERT
MAX_TRACED_ALERTS = 5000  # analysis.MAX_TRACED_ALERTS
MAX_TRACE_STEPS = 64  # sinks.MAX_TRACE_STEPS
MAX_LISTED_VARIABLES = 1000
MAX_OFFSET = 1_000_000_000  # far above any alert count; keeps the echoed offset a safe JSON integer
# Shares of the server's response limit: the labeled variables may use VARIABLES_BUDGET_SHARE, the variables and
# the alert page together RESPONSE_BUDGET_SHARE; the rest is left for warnings, diagnostics and the envelope.
VARIABLES_BUDGET_SHARE = 0.25
RESPONSE_BUDGET_SHARE = 0.75
# The diagnostics lists (unmatched manual sources, unknown manual labels) may use DIAGNOSTICS_BUDGET_SHARE; they and
# the rules' labels are measured and taken off the alert page's budget, so a small response limit still answers.
DIAGNOSTICS_BUDGET_SHARE = 0.1
CHECK_EVERY_VARS = 4096  # SSA variables built between two cancellation and deadline checks
SEVERITIES = ("info", "low", "medium", "high", "critical")  # sinks.SEVERITIES
SITE_KINDS = ("call", "indirect-call", "indirect-jump", "store-address", "load-address")  # models.SITE_KINDS
DEF_KINDS = ("assign", "phi", "call", "load", "store", "param", "const")  # models.Kind

_VAR_TEXT = re.compile(r"(.+)#([0-9]{1,19})")

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
HEX_OR_NULL = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}
PAGE = {"type": "object", "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"]}
NAMES = {"type": "array", "maxItems": MAX_LABELS, "items": {"type": "string"}}
COUNT = {"type": "integer", "minimum": 0}
# The canonical shapes rules.rules_to_dict emits (see dataflow_labels.core.rules), used to document the
# rules document returned by parse_rules and echoed by scan.
SOURCE_TARGETS = ("return", "args", "params")  # rules.SOURCE_TARGETS
_LABEL_OUT = {
    "type": "object",
    "required": ["name", "color"],
    "properties": {"name": {"type": "string", "description": "Label name."},
                   "color": {"type": "string", "description": "Display color: a name such as 'red' or a #rrggbb hex color."}},
}
_POSITIONS = {
    "type": "array",
    "items": {"type": ["integer", "string"]},
    "description": "Argument or parameter positions: integers, with at most one 'N..' open-range string.",
}

# ---------------------------------------------------------------------------
# input schema fragments
# ---------------------------------------------------------------------------


def _var_schema(description: str) -> Dict[str, Any]:
    return {
        "type": "string",
        "minLength": 3,
        "maxLength": 1045,
        "pattern": "^.+#[0-9]{1,19}$",
        "description": description,
    }


def _vars_schema(description: str, max_items: int) -> Dict[str, Any]:
    return {"type": "array", "maxItems": max_items, "items": _var_schema("An SSA variable, name#version."), "description": description}


def _groups_schema(description: str) -> Dict[str, Any]:
    return {
        "type": "array",
        "maxItems": MAX_ARGS,
        "description": description,
        "items": {
            "type": "array",
            "maxItems": MAX_ARG_VARS,
            "items": _var_schema("An SSA variable, name#version."),
        },
    }


def _index_schema(description: str) -> Dict[str, Any]:
    return {"type": "integer", "minimum": 0, "maximum": MAX_INDEX, "description": description}


VAR_NOTE = (
    "SSA variables are written as MLIL SSA prints them, name#version (rdi#0, var_18#1, rax_2#3); every "
    "variable belongs to the function of the item that names it. Names starting with < are reserved for "
    "synthetic variables: <mem>#N for memory version N, <global 0x404000>#N for a global object."
)

FUNCTION_SCHEMA = object_schema(
    {
        "address": address_schema("Start address of the function (bn_functions)."),
        "name": {"type": "string", "maxLength": 1024, "description": "Raw symbol name (bn_functions); default empty."},
        "returns": _vars_schema("SSA variables the function returns (operands of its MLIL SSA ret instructions).", MAX_OPERANDS),
        "varargs": _index_schema("Parameter position of the <varargs>#0 parameter of a variadic function."),
        "param_writes": {
            "type": "array",
            "maxItems": MAX_INDEX + 1,
            "description": "Per pointer parameter, the variables standing for the memory it points to as the "
            "function leaves it (what *out = data stores). Omit to let a parameter's own labels flow back to "
            "the caller's argument.",
            "items": object_schema(
                {
                    "index": _index_schema("Parameter position."),
                    "vars": _vars_schema("Variables standing for the written memory.", MAX_OPERANDS),
                },
                ["index", "vars"],
            ),
        },
        "memory_writes": _vars_schema("Memory versions (<mem>#N) the function stores to.", MAX_OPERANDS),
        "param_contents": {
            "type": "array",
            "maxItems": MAX_INDEX + 1,
            "description": "Per pointer parameter, the variable standing for the memory it points to on entry.",
            "items": object_schema(
                {"index": _index_schema("Parameter position."), "var": _var_schema("The content variable.")},
                ["index", "var"],
            ),
        },
    },
    ["address"],
)

DEFINITION_SCHEMA = object_schema(
    {
        "function": address_schema("Start address of the function the variable belongs to."),
        "var": _var_schema("The SSA variable this instruction defines (left-hand side in MLIL SSA)."),
        "kind": {
            "type": "string",
            "enum": list(DEF_KINDS),
            "description": "assign (var = expression of operands), phi (var = phi(operands)), call (var = result "
            "of a call), load (var = [address], operands: the address and <mem> versions read), store (a new "
            "<mem> version, operands: the stored value and address), param (an incoming parameter, needs "
            "index), const (a constant, no operands).",
        },
        "operands": _vars_schema("SSA variables read by the right-hand side.", MAX_OPERANDS),
        "callee": address_schema("call only: address of the called function when it is known."),
        "args": _groups_schema("call only: per argument position, the SSA variables that argument reads "
                               "(default: one operand per argument)."),
        "index": _index_schema("param: the parameter position (required); call: the output position."),
        "address": address_schema("Address of the defining instruction (absent for parameters)."),
    },
    ["function", "var", "kind"],
)

CALL_SITE_SCHEMA = object_schema(
    {
        "function": address_schema("Start address of the calling function."),
        "address": address_schema("Address of the call (or pseudo-site) instruction."),
        "callee": address_schema("Address of the called function when it is known."),
        "callee_name": {
            "type": "string",
            "maxLength": 1024,
            "description": "Raw symbol name of the target (import or function name, as bn_callees lists it); "
            "empty or absent for an indirect call. Rules match this name.",
        },
        "args": _groups_schema("Per argument position, the SSA variables the argument reads (pointer values "
                               "and, optionally, content variables listed in analysis.contents)."),
        "outputs": _vars_schema("SSA variables the call defines (its results).", MAX_OUTPUTS),
        "memory_out": _var_schema("The <mem>#N version after the call, when memory is tracked."),
        "writes": _groups_schema("Per argument position (one entry per argument), the variables standing for "
                                 "the memory that argument points to after the call (the buffer recv fills)."),
        "kind": {
            "type": "string",
            "enum": list(SITE_KINDS),
            "description": "call (default) or a pseudo-site that only sink rules check: indirect-call / "
            "indirect-jump (args[0]: the variables of the unresolved target), store-address / load-address "
            "(args[0]: the variables of the accessed address).",
        },
    },
    ["function", "address"],
)

CONTENT_SCHEMA = object_schema(
    {
        "function": address_schema("Start address of the function the variable belongs to."),
        "var": _var_schema("A variable that stands for pointed-to memory as an argument sees it."),
    },
    ["function", "var"],
)

ANALYSIS_SCHEMA = object_schema(
    {
        "functions": {
            "type": "array",
            "minItems": 1,
            "maxItems": MAX_FUNCTIONS,
            "description": "The analysed functions (from bn_functions; returns from the ret instructions of "
            "get_il view=mlil ssa=true). Calls to any function not listed here are treated as calls to "
            "unanalysed code (rules and the unknown_calls policy decide what they pass on).",
            "items": FUNCTION_SCHEMA,
        },
        "defs": {
            "type": "array",
            "maxItems": MAX_DEFINITIONS,
            "description": "One definition per SSA variable, from get_il view=mlil ssa=true of each listed "
            "function (bn_ssa_def gives the defining instruction of one variable): every instruction that "
            "assigns a variable becomes {function, var, kind, operands, address}. " + VAR_NOTE,
            "items": DEFINITION_SCHEMA,
        },
        "call_sites": {
            "type": "array",
            "maxItems": MAX_CALL_SITES,
            "description": "Every call instruction of the listed functions in MLIL SSA, with the callee address "
            "and raw name (bn_callees), the variables each argument reads and the variables the call defines.",
            "items": CALL_SITE_SCHEMA,
        },
        "contents": {
            "type": "array",
            "maxItems": MAX_CONTENTS,
            "description": "Optional: argument variables that stand for pointed-to memory rather than a pointer "
            "value, so an analysed callee receives them in its parameter's memory (param_contents).",
            "items": CONTENT_SCHEMA,
        },
    },
    ["functions", "defs"],
    description="An MLIL SSA program model obtained from Binary Ninja (the plugin's own extractor builds the "
    "same model inside Binary Ninja).",
)

RULES_SCHEMA = {
    "type": "object",
    "description": "A Dataflow Labels rules document: {\"version\": 1, \"labels\": [{name, color}], \"sources\": "
    "[{function, label, target, indices}], \"propagators\": [...], \"sanitizers\": [...], \"sinks\": [...]}, "
    "exactly as dataflow-labels.parse_rules returns it in data.document. Default: the plugin's built-in rules "
    "(C runtime, POSIX, OpenSSL and Win32 sources, propagators and sinks).",
}

MANUAL_SOURCE_SCHEMA = object_schema(
    {
        "address": address_schema("Instruction address (defs, arg) or function start (param)."),
        "label": {"type": "string", "minLength": 1, "maxLength": 64, "description": "A label defined by the rules."},
        "target": {
            "type": "string",
            "enum": ["defs", "arg", "param"],
            "description": "defs (default): every variable defined at the address; arg: the memory argument "
            "index of the call at the address points to, after the call; param: parameter index (or every "
            "parameter) of the function starting at the address.",
        },
        "index": _index_schema("Argument or parameter position (required for arg, not allowed for defs)."),
    },
    ["address", "label"],
)

MANUAL_SINK_SCHEMA = object_schema(
    {
        "address": address_schema("Address of the call checked like a sink, whatever its target."),
        "params": {
            "type": "array",
            "maxItems": MAX_RULE_INDICES,
            "items": {"type": "integer", "minimum": 0, "maximum": MAX_INDEX},
            "description": "Argument positions to check (default: every argument).",
        },
        "severity": {"type": "string", "enum": list(SEVERITIES), "description": "Severity (default high)."},
        "name": {"type": "string", "maxLength": 128, "description": "Name shown in alerts (default: manual sink)."},
    },
    ["address"],
)

# ---------------------------------------------------------------------------
# output schemas
# ---------------------------------------------------------------------------

TRACE_SCHEMA = {
    "type": "object",
    "required": ["label", "truncated", "steps"],
    "properties": {
        "label": {"type": "string"},
        "truncated": {"type": "boolean"},
        "steps": {
            "type": "array",
            "maxItems": MAX_TRACE_STEPS,
            "items": {
                "type": "object",
                "required": ["function", "address", "text"],
                "properties": {"function": HEX, "address": HEX_OR_NULL, "text": {"type": "string"}},
            },
        },
    },
}

ALERT_SCHEMA = {
    "type": "object",
    "required": ["function", "function_name", "address", "kind", "callee", "callee_name", "severity", "rule",
                 "labels", "arguments", "traces", "comment"],
    "properties": {
        "function": HEX,
        "function_name": {"type": ["string", "null"]},
        "address": HEX,
        "kind": {"type": "string", "enum": [kind.replace("-", "_") for kind in SITE_KINDS]},
        "callee": HEX_OR_NULL,
        "callee_name": {"type": ["string", "null"]},
        "severity": {"type": "string", "enum": list(SEVERITIES)},
        "rule": {
            "type": "object",
            "required": ["name", "pattern", "manual"],
            "properties": {"name": {"type": "string"}, "pattern": {"type": ["string", "null"]}, "manual": {"type": "boolean"}},
        },
        "labels": NAMES,
        "arguments": {
            "type": "array",
            "maxItems": MAX_ARGS,
            "items": {"type": "object", "required": ["position", "labels"],
                      "properties": {"position": {"type": "integer", "minimum": 0}, "labels": NAMES}},
        },
        "traces": {"type": "array", "maxItems": MAX_TRACES_PER_ALERT, "items": TRACE_SCHEMA},
        "comment": {"type": "string"},
    },
}

SCAN_DATA_SCHEMA = {
    "type": "object",
    "required": ["rules", "program", "alerts", "severity_counts", "labeled_variables", "stats", "diagnostics"],
    "properties": {
        "rules": {
            "type": "object",
            "required": ["origin", "labels", "sources", "propagators", "sanitizers", "sinks"],
            "properties": {
                "origin": {"type": "string", "enum": ["built_in", "supplied"],
                           "description": "built_in: the plugin's default rules were used; supplied: the rules argument."},
                "labels": {"type": "array", "maxItems": MAX_LABELS, "items": _LABEL_OUT,
                           "description": "The labels the rule set defines."},
                "sources": {**COUNT, "description": "Number of source rules in the rule set."},
                "propagators": {**COUNT, "description": "Number of propagator rules."},
                "sanitizers": {**COUNT, "description": "Number of sanitizer rules."},
                "sinks": {**COUNT, "description": "Number of sink rules."},
            },
        },
        "program": {
            "type": "object",
            "required": ["functions", "defs", "call_sites", "contents"],
            "properties": {
                "functions": {**COUNT, "description": "Analysed functions in the supplied model."},
                "defs": {**COUNT, "description": "SSA variable definitions in the model."},
                "call_sites": {**COUNT, "description": "Call sites and pseudo-sites in the model."},
                "contents": {**COUNT, "description": "Content variables (pointed-to memory) in the model."},
            },
        },
        "alerts": {**PAGE, "properties": {"items": {"type": "array", "items": ALERT_SCHEMA}}},
        "severity_counts": {
            "type": "object",
            "required": list(SEVERITIES),
            "properties": {severity: {**COUNT} for severity in SEVERITIES},
            "description": "Number of alerts per severity.",
        },
        "labeled_variables": {
            "type": "object",
            "required": ["items", "total", "listed", "truncated"],
            "properties": {
                "items": {
                    "type": "array",
                    "maxItems": MAX_LISTED_VARIABLES,
                    "items": {
                        "type": "object",
                        "required": ["function", "variable", "address", "labels"],
                        "properties": {"function": HEX, "variable": {"type": "string"}, "address": HEX_OR_NULL,
                                       "labels": NAMES},
                    },
                },
                "total": {**COUNT, "description": "Total labeled variables found."},
                "listed": {**COUNT, "description": "Number of variables returned in items."},
                "truncated": {"type": "boolean", "description": "True when more labeled variables exist than were listed."},
            },
        },
        "stats": {
            "type": "object",
            "required": ["complete", "reason", "iterations", "variables", "functions", "contexts", "summary_hits",
                         "widened_functions", "grown_contexts", "skipped_functions", "flows", "flows_truncated"],
            "properties": {
                "complete": {"type": "boolean", "description": "False when the propagation stopped early (see reason)."},
                "reason": {"type": ["string", "null"], "description": "Why it stopped early, or null when complete."},
                "iterations": {**COUNT, "description": "Node evaluations performed."},
                "variables": {**COUNT, "description": "SSA variables admitted."},
                "functions": {**COUNT, "description": "Functions propagated."},
                "contexts": {**COUNT, "description": "Calling contexts kept."},
                "summary_hits": {**COUNT, "description": "Reuses of a cached function summary."},
                "widened_functions": {**COUNT, "description": "Functions whose contexts were widened."},
                "grown_contexts": {**COUNT, "description": "Contexts that grew during propagation."},
                "skipped_functions": {
                    "type": "array",
                    "maxItems": 100,
                    "items": {"type": "string", "pattern": "^0x[0-9a-f]+$"},
                    "description": "Start addresses (0x hex) of functions skipped by the variable budget; at most the first 100.",
                },
                "flows": {**COUNT, "description": "Flow edges the propagator rules produced."},
                "flows_truncated": {"type": "boolean", "description": "True when more flow edges existed than the core keeps."},
            },
        },
        "diagnostics": {
            "type": "object",
            "required": ["unmatched_manual_sources", "unknown_manual_labels"],
            "properties": {
                "unmatched_manual_sources": {
                    "type": "array",
                    "maxItems": MAX_MANUAL,
                    "items": {
                        "type": "object",
                        "required": ["address", "label", "target", "index"],
                        "properties": {
                            "address": HEX,
                            "label": {"type": "string", "description": "The label the manual source would attach."},
                            "target": {"type": "string", "enum": ["defs", "arg", "param"],
                                       "description": "What the source targets (defs, arg or param)."},
                            "index": {"type": ["integer", "null"], "minimum": 0,
                                      "description": "Argument or parameter index, or null for defs / every parameter."},
                        },
                    },
                    "description": "Manual sources that matched no variable of the supplied data.",
                },
                "unknown_manual_labels": {"type": "array", "maxItems": MAX_MANUAL, "items": {"type": "string"},
                                          "description": "Labels named by manual sources but not defined by the rules."},
            },
        },
    },
}

_RULE_SOURCE_OUT = {
    "type": "object",
    "required": ["function", "label", "target", "indices"],
    "properties": {
        "function": {"type": "string", "description": "Function name pattern the source matches."},
        "label": {"type": "string", "description": "Label the source attaches."},
        "target": {"type": "string", "enum": list(SOURCE_TARGETS),
                   "description": "return (call results), args (the memory the listed arguments fill) or params "
                   "(the listed parameters)."},
        "indices": _POSITIONS,
    },
}
_RULE_PROPAGATOR_OUT = {
    "type": "object",
    "required": ["function", "from", "to", "return"],
    "properties": {
        "function": {"type": "string", "description": "Function name pattern the propagator matches."},
        "from": {**_POSITIONS, "description": "Source argument positions."},
        "to": {**_POSITIONS, "description": "Destination argument positions."},
        "return": {"type": "boolean", "description": "Whether labels also flow to the call result."},
        "replace": {"type": "boolean", "description": "Present and true when the result gets only what the rules give it."},
    },
}
_RULE_SANITIZER_OUT = {
    "type": "object",
    "required": ["function", "labels", "return", "args"],
    "properties": {
        "function": {"type": "string", "description": "Function name pattern the sanitizer matches."},
        "labels": {"type": "array", "items": {"type": "string"}, "description": "Labels removed (empty means every label)."},
        "return": {"type": "boolean", "description": "Whether the call result is cleaned."},
        "args": {**_POSITIONS, "description": "Argument positions whose memory is cleaned."},
    },
}
_RULE_SINK_OUT = {
    "type": "object",
    "required": ["params", "severity", "labels", "name"],
    "properties": {
        "params": {**_POSITIONS, "description": "Argument positions checked for labeled data."},
        "severity": {"type": "string", "enum": list(SEVERITIES), "description": "Alert severity when the sink fires."},
        "labels": {"type": "array", "items": {"type": "string"}, "description": "Labels that trigger the sink (empty means any)."},
        "name": {"type": "string", "description": "Display name of the sink."},
        "function": {"type": "string", "description": "Function name pattern (present only for a call sink)."},
        "kind": {"type": "string", "description": "Pseudo-site kind such as indirect-call (present only for a non-call sink)."},
    },
}

RULES_DATA_SCHEMA = {
    "type": "object",
    "required": ["origin", "counts", "document"],
    "properties": {
        "origin": {"type": "string", "enum": ["built_in", "supplied"],
                   "description": "built_in: the plugin's default rules; supplied: the rules argument, re-serialized."},
        "counts": {
            "type": "object",
            "required": ["labels", "sources", "propagators", "sanitizers", "sinks"],
            "properties": {key: {**COUNT} for key in ("labels", "sources", "propagators", "sanitizers", "sinks")},
            "description": "Number of entries in each section of the document.",
        },
        "document": {
            "type": "object",
            "required": ["format", "version", "labels", "sources", "propagators", "sanitizers", "sinks"],
            "description": "The canonical rules document, re-loadable as the rules argument of dataflow-labels.scan.",
            "properties": {
                "format": {"type": "string", "description": "The rules-file format tag (dataflow-labels-rules)."},
                "version": {"type": "integer", "description": "The rules-file format version."},
                "labels": {"type": "array", "maxItems": MAX_LABELS, "items": _LABEL_OUT},
                "sources": {"type": "array", "maxItems": MAX_RULES_PER_SECTION, "items": _RULE_SOURCE_OUT},
                "propagators": {"type": "array", "maxItems": MAX_RULES_PER_SECTION, "items": _RULE_PROPAGATOR_OUT},
                "sanitizers": {"type": "array", "maxItems": MAX_RULES_PER_SECTION, "items": _RULE_SANITIZER_OUT},
                "sinks": {"type": "array", "maxItems": MAX_RULES_PER_SECTION, "items": _RULE_SINK_OUT},
            },
        },
    },
}


# ---------------------------------------------------------------------------
# building core objects from the supplied data
# ---------------------------------------------------------------------------


def _import(ctx: CallContext, *names: str) -> Dict[str, Any]:
    """The core modules this adapter uses, imported lazily through the contract."""
    return {name: ctx.import_core(PLUGIN_ID, PACKAGE, name) for name in names}


class _Builder:
    """Turns the supplied JSON into core model objects, naming the JSON path of every rejected item.

    Cancellation and the deadline are checked every :data:`CHECK_EVERY_VARS` variables built, wherever they
    come from: one item can carry thousands of variables, so checking per item alone leaves long gaps.
    """

    def __init__(self, core: Dict[str, Any], ctx: CallContext) -> None:
        self.models = core["models"]
        self.error = core["errors"].DataflowError
        self.ctx = ctx
        self.built = 0

    def make(self, where: str, factory: Any, *args: Any, **kwargs: Any) -> Any:
        try:
            return factory(*args, **kwargs)
        except self.error as exc:  # the core's base error class: every rejection of bad input
            raise InputError(f"{where}: {exc}") from None

    def var(self, func: int, text: str, where: str) -> Any:
        self.built += 1
        if self.built % CHECK_EVERY_VARS == 0:
            self.ctx.check()
        match = _VAR_TEXT.fullmatch(text)
        if match is None:
            raise InputError(f"{where}: {text[:80]!r} is not an SSA variable written as name#version")
        return self.make(where, self.models.SSAVar, func, match.group(1), int(match.group(2)))

    def vars(self, func: int, values: List[str], where: str) -> Tuple[Any, ...]:
        return tuple(self.var(func, text, f"{where}[{index}]") for index, text in enumerate(values))

    def groups(self, func: int, values: List[List[str]], where: str) -> Tuple[Tuple[Any, ...], ...]:
        return tuple(self.vars(func, group, f"{where}[{index}]") for index, group in enumerate(values))


def _optional_address(value: Any, where: str) -> Optional[int]:
    return None if value is None else parse_address(value, where)


def _build_functions(build: _Builder, items: List[Dict[str, Any]]) -> Tuple[List[Any], Dict[int, str]]:
    infos: List[Any] = []
    names: Dict[int, str] = {}
    for index, item in enumerate(items):
        where = f"$.analysis.functions[{index}]"
        func = parse_address(item["address"], f"{where}.address")
        if func in names:
            raise InputError(f"{where}: the function {hex_address(func)} is listed twice")
        param_writes = None
        if "param_writes" in item:
            param_writes = tuple(
                (entry["index"], build.vars(func, entry["vars"], f"{where}.param_writes[{n}].vars"))
                for n, entry in enumerate(item["param_writes"])
            )
        param_contents = tuple(
            (entry["index"], build.var(func, entry["var"], f"{where}.param_contents[{n}].var"))
            for n, entry in enumerate(item.get("param_contents", []))
        )
        info = build.make(
            where,
            build.models.FunctionInfo,
            address=func,
            name=item.get("name", ""),
            returns=build.vars(func, item.get("returns", []), f"{where}.returns"),
            param_writes=param_writes,
            varargs=item.get("varargs"),
            memory_writes=build.vars(func, item.get("memory_writes", []), f"{where}.memory_writes"),
            param_contents=param_contents,
        )
        infos.append(info)
        names[func] = info.name
    return infos, names


def _build_definitions(build: _Builder, items: List[Dict[str, Any]], ctx: CallContext) -> List[Any]:
    defs: List[Any] = []
    seen = set()
    for index, item in enumerate(items):
        if index % 4096 == 4095:
            ctx.check()
        where = f"$.analysis.defs[{index}]"
        func = parse_address(item["function"], f"{where}.function")
        var = build.var(func, item["var"], f"{where}.var")
        if var in seen:
            raise InputError(
                f"{where}: {item['var']} of function {hex_address(func)} is defined twice "
                "(one definition per SSA variable)"
            )
        seen.add(var)
        defs.append(
            build.make(
                where,
                build.models.SSADef,
                var=var,
                kind=item["kind"],
                operands=build.vars(func, item.get("operands", []), f"{where}.operands"),
                callee=_optional_address(item.get("callee"), f"{where}.callee"),
                args=build.groups(func, item.get("args", []), f"{where}.args"),
                index=item.get("index"),
                address=_optional_address(item.get("address"), f"{where}.address"),
            )
        )
    return defs


def _build_call_sites(build: _Builder, items: List[Dict[str, Any]], ctx: CallContext) -> List[Any]:
    sites: List[Any] = []
    for index, item in enumerate(items):
        if index % 4096 == 4095:
            ctx.check()
        where = f"$.analysis.call_sites[{index}]"
        func = parse_address(item["function"], f"{where}.function")
        memory = item.get("memory_out")
        sites.append(
            build.make(
                where,
                build.models.CallSite,
                func=func,
                address=parse_address(item["address"], f"{where}.address"),
                callee=_optional_address(item.get("callee"), f"{where}.callee"),
                callee_name=item.get("callee_name", ""),
                args=build.groups(func, item.get("args", []), f"{where}.args"),
                outputs=build.vars(func, item.get("outputs", []), f"{where}.outputs"),
                memory_out=None if memory is None else build.var(func, memory, f"{where}.memory_out"),
                writes=build.groups(func, item.get("writes", []), f"{where}.writes"),
                kind=item.get("kind", "call"),
            )
        )
    return sites


def _build_program(core: Dict[str, Any], analysis: Dict[str, Any], ctx: CallContext) -> Tuple[Any, Dict[int, str]]:
    """The core ``Program`` the plugin's extractor would build from the same MLIL SSA, and the function names."""
    build = _Builder(core, ctx)
    infos, names = _build_functions(build, analysis["functions"])
    defs = _build_definitions(build, analysis["defs"], ctx)
    sites = _build_call_sites(build, analysis.get("call_sites", []), ctx)
    contents = frozenset(
        build.var(
            parse_address(item["function"], f"$.analysis.contents[{index}].function"),
            item["var"],
            f"$.analysis.contents[{index}].var",
        )
        for index, item in enumerate(analysis.get("contents", []))
    )
    program = build.make("$.analysis", build.models.Program, defs, infos, sites, contents)
    owners = {definition.var.func for definition in program.defs.values()} | {site.func for site in program.call_sites}
    unlisted = sorted(func for func in owners if func not in names)
    if unlisted:
        shown = ", ".join(hex_address(func) for func in unlisted[:5])
        more = f" and {len(unlisted) - 5} more" if len(unlisted) > 5 else ""
        ctx.warn(
            f"definitions or call sites belong to functions missing from analysis.functions ({shown}{more}); "
            "they are propagated, but calls to those functions are treated as calls to unanalysed code"
        )
    return program, names


def _load_rules(core: Dict[str, Any], document: Optional[Dict[str, Any]]) -> Tuple[Any, str]:
    """The rule set: ``rules.rules_from_dict`` of the supplied document, else ``rules.default_rules()``."""
    rules = core["rules"]
    if document is None:
        return rules.default_rules(), "built_in"
    try:
        return rules.rules_from_dict(document, "$.rules"), "supplied"
    except core["errors"].DataflowError as exc:
        raise InputError(f"the rules document is invalid: {exc}") from None


def _manual(core: Dict[str, Any], args: Dict[str, Any], ctx: CallContext) -> Tuple[Tuple[Any, ...], Tuple[Any, ...]]:
    build = _Builder(core, ctx)
    rules = core["rules"]
    sources = tuple(
        build.make(
            f"$.manual_sources[{index}]",
            rules.ManualSource,
            parse_address(item["address"], f"$.manual_sources[{index}].address"),
            item["label"],
            item.get("target", "defs"),
            item.get("index"),
        )
        for index, item in enumerate(args["manual_sources"])
    )
    sinks = tuple(
        build.make(
            f"$.manual_sinks[{index}]",
            rules.ManualSink,
            parse_address(item["address"], f"$.manual_sinks[{index}].address"),
            tuple(item.get("params", [])),
            item.get("severity", "high"),
            item.get("name", ""),
        )
        for index, item in enumerate(args["manual_sinks"])
    )
    return sources, sinks


# ---------------------------------------------------------------------------
# output
# ---------------------------------------------------------------------------


def _optional_hex(value: Optional[int]) -> Optional[str]:
    return None if value is None else hex_address(value)


def _alert(alert: Any, names: Dict[int, str], comment: str) -> Dict[str, Any]:
    site, rule = alert.site, alert.rule
    return {
        "function": hex_address(site.func),
        "function_name": names.get(site.func) or None,
        "address": hex_address(site.address),
        "kind": site.kind.replace("-", "_"),
        "callee": _optional_hex(site.callee),
        "callee_name": site.callee_name or None,
        "severity": rule.severity,
        "rule": {
            "name": rule.display_name,
            "pattern": rule.func_name_pattern if rule.kind == "call" and rule.address is None else None,
            "manual": rule.address is not None,
        },
        "labels": list(alert.labels_at_site.names()),
        "arguments": [{"position": position, "labels": list(labels.names())} for position, labels in alert.param_labels],
        "traces": [
            {
                "label": trace.label,
                "truncated": trace.truncated,
                "steps": [
                    {"function": hex_address(step.func), "address": _optional_hex(step.address), "text": step.text}
                    for step in trace.steps
                ],
            }
            for trace in alert.traces
        ],
        "comment": comment,
    }


def _json_size(item: Any) -> int:
    """Bytes of ``item`` in the envelope's JSON form (lone surrogates count as the 3 bytes they become)."""
    return len(json.dumps(item, ensure_ascii=False, separators=(",", ":")).encode("utf-8", "surrogatepass"))


def _fit(items: List[Dict[str, Any]], budget: int) -> int:
    """How many leading ``items`` fit in ``budget`` bytes of JSON (at least one when there are any)."""
    used = 0
    for count, item in enumerate(items):
        used += _json_size(item) + 1
        if used > budget and count:
            return count
    return len(items)


def _shrink_alert(item: Dict[str, Any], budget: int) -> bool:
    """Cut one alert down to ``budget`` bytes of JSON (plus its separator); True when anything was dropped.

    A lone alert can be larger than the whole page budget (four long traces, or hundreds of arguments each
    with many labels), and no offset could then return it.  Its traces go first, then the argument entries and
    the site labels from the end, and last the comment is clipped; the fixed fields always stay.
    """
    excess = _json_size(item) + 1 - budget
    if excess <= 0:
        return False
    for key in ("traces", "arguments", "labels"):
        entries = item[key]
        while entries and excess > 0:
            excess -= _json_size(entries.pop()) + 1
        excess = _json_size(item) + 1 - budget  # exact again after the estimate
        if excess <= 0:
            return True
    comment = item["comment"]
    keep = len(comment) - excess - 3  # each character dropped saves at least one byte of JSON
    item["comment"] = comment[:keep] + "..." if keep > 0 else ""
    return True


def _budget(core: Dict[str, Any], args: Dict[str, Any]) -> Any:
    options = {
        key: args[name]
        for key, name in (("max_iterations", "max_iterations"), ("max_vars", "max_variables"), ("max_contexts", "max_contexts"))
        if name in args
    }
    return core["engine"].Budget(**options)  # the schema keeps every value inside the core's ranges


def _scan(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    core = _import(ctx, "errors", "models", "rules", "engine", "analysis", "reporter")
    rules, origin = _load_rules(core, args.get("rules"))
    manual_sources, manual_sinks = _manual(core, args, ctx)
    program, names = _build_program(core, args["analysis"], ctx)
    budget = _budget(core, args)
    ctx.check()
    try:
        analysis = core["analysis"].analyze(
            program,
            rules,
            manual_sources,
            manual_sinks=manual_sinks,
            budget=budget,
            unknown_calls=args["unknown_calls"],
            cancel=ctx.should_stop,
            traces=args["traces"],
            unknown_writes=args["unknown_writes"],
        )
    except core["errors"].DataflowError as exc:
        raise InputError(f"the supplied analysis cannot be propagated: {exc}") from None
    stats = analysis.stats
    if stats.reason == "cancelled":
        ctx.check()  # raises the precise error: timeout or cancelled
        raise InternalError("the propagation reported a cancellation although the call was not cancelled")
    if not stats.complete:
        ctx.mark_truncated(
            f"the propagation stopped early ({stats.reason}); labels and alerts may be missing -- raise "
            "max_iterations or max_variables"
        )
    if analysis.seeds.flows_truncated:
        ctx.mark_truncated("the propagator rules produced more flow edges than the core keeps; some flows were dropped")

    ordered = core["reporter"].severity_order(analysis.alerts)  # most severe first, then function and address
    if args["traces"] and len(ordered) > MAX_TRACED_ALERTS:
        ctx.warn(f"only the first {MAX_TRACED_ALERTS} alerts in site order carry traces; the core stops tracing there")
    severity_counts = {severity: 0 for severity in SEVERITIES}
    for alert in ordered:
        severity_counts[alert.rule.severity] += 1

    total_labeled = sum(1 for labels in analysis.labels.values() if labels)
    limit = args["max_labeled_variables"]
    variables: Tuple[Any, ...] = ()
    cut = False
    if limit:
        variables, cut = core["analysis"].labeled_variables(analysis, limit=limit)
        if cut:
            ctx.mark_truncated(f"only {limit} of {total_labeled} labeled variables are listed; raise max_labeled_variables")
    listed = [
        {
            "function": hex_address(item.var.func),
            "variable": str(item.var),
            "address": _optional_hex(item.address),
            "labels": list(item.labels.names()),
        }
        for item in variables
    ]
    response_bytes = ctx.config.limits().max_response_bytes
    kept = _fit(listed, int(response_bytes * VARIABLES_BUDGET_SHARE))
    if kept < len(listed):
        listed, cut = listed[:kept], True
        ctx.mark_truncated(
            f"only {kept} of {total_labeled} labeled variables are listed to stay within the server's response size limit"
        )
    variables_size = sum(_json_size(item) + 1 for item in listed)

    # The diagnostics lists get their own share; they and the rules' labels are measured, not assumed to fit.
    unmatched_all = [
        {"address": hex_address(source.address), "label": source.label, "target": source.target, "index": source.index}
        for source in analysis.seeds.unmatched_manual
    ]
    unknown_all = list(analysis.seeds.unknown_manual_labels)
    diagnostics_budget = int(response_bytes * DIAGNOSTICS_BUDGET_SHARE)
    unmatched = unmatched_all[: _fit(unmatched_all, diagnostics_budget)]
    unknown = unknown_all[: _fit(unknown_all, diagnostics_budget - sum(_json_size(item) + 1 for item in unmatched))]
    rules_labels = [{"name": label.name, "color": label.color} for label in rules.labels]
    fixed_size = _json_size(rules_labels) + _json_size(unmatched) + _json_size(unknown)

    # Only the requested page is converted; it is then shortened to the response budget left by the rest.
    comment_for = core["analysis"].comment_for_alerts
    alert_page = ctx.page(ordered, args["offset"], args["limit"])
    alert_page["items"] = [_alert(alert, names, comment_for([alert])) for alert in alert_page["items"]]
    alerts_budget = int(response_bytes * RESPONSE_BUDGET_SHARE) - variables_size - fixed_size
    kept = _fit(alert_page["items"], alerts_budget)
    if kept < alert_page["returned"]:
        end = args["offset"] + kept
        alert_page.update(items=alert_page["items"][:kept], returned=kept, truncated=True, next_offset=end)
        ctx.mark_truncated(
            f"the alert page was shortened to {kept} alert(s) to stay within the server's response size limit; call "
            f"again with offset={end} for the next alerts"
        )
    if alert_page["items"] and _shrink_alert(alert_page["items"][0], alerts_budget):
        ctx.mark_truncated(
            f"the alert at {alert_page['items'][0]['address']} alone exceeds the server's response size limit; some of "
            "its traces, arguments or labels were dropped (call with traces=false to leave more room)"
        )

    if total_labeled == 0:
        ctx.warn(
            "no source labeled anything: no call or function in the supplied data matched the source rules and no "
            "manual source applied; compare callee_name and function names with the rules (dataflow-labels.parse_rules)"
        )
    if not ordered:
        ctx.warn(
            "no labeled data reaches a sink in the supplied data; definitions, call sites or memory missing from "
            "it can hide real flows"
        )
    if unmatched_all:
        ctx.warn(f"{len(unmatched_all)} manual source(s) matched no variable of the supplied data")
    if len(unmatched) < len(unmatched_all):
        ctx.mark_truncated(
            f"only {len(unmatched)} of {len(unmatched_all)} unmatched manual sources are listed to stay within the "
            "server's response size limit"
        )
    if unknown_all:
        ctx.warn("some manual sources name labels the rules do not define; they were ignored")
    if len(unknown) < len(unknown_all):
        ctx.mark_truncated(
            f"only {len(unknown)} of {len(unknown_all)} unknown manual labels are listed to stay within the server's "
            "response size limit"
        )
    if len(stats.skipped_functions) > 100:
        ctx.warn(f"{len(stats.skipped_functions)} functions were skipped by the variable budget; the first 100 are listed")

    data = {
        "rules": {
            "origin": origin,
            "labels": rules_labels,
            "sources": len(rules.sources),
            "propagators": len(rules.propagators),
            "sanitizers": len(rules.sanitizers),
            "sinks": len(rules.sinks),
        },
        "program": {
            "functions": len(program.functions),
            "defs": len(program.defs),
            "call_sites": len(program.call_sites),
            "contents": len(program.contents),
        },
        "alerts": alert_page,
        "severity_counts": severity_counts,
        "labeled_variables": {"items": listed, "total": total_labeled, "listed": len(listed), "truncated": bool(cut)},
        "stats": {
            "complete": stats.complete,
            "reason": stats.reason or None,
            "iterations": stats.iterations,
            "variables": stats.variables,
            "functions": stats.functions,
            "contexts": stats.contexts,
            "summary_hits": stats.summary_hits,
            "widened_functions": stats.widened_functions,
            "grown_contexts": stats.grown_contexts,
            "skipped_functions": [hex_address(func) for func in stats.skipped_functions[:100]],
            "flows": len(analysis.seeds.flows),
            "flows_truncated": analysis.seeds.flows_truncated,
        },
        "diagnostics": {
            "unmatched_manual_sources": unmatched,
            "unknown_manual_labels": unknown,
        },
    }
    return ToolResult(data)


def _parse_rules(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _import(ctx, "errors", "rules")
    rules, origin = _load_rules(core, args.get("rules"))
    document = core["rules"].rules_to_dict(rules)  # the canonical, re-loadable rules file form (plugin README)
    return {
        "origin": origin,
        "counts": {key: len(document[key]) for key in ("labels", "sources", "propagators", "sanitizers", "sinks")},
        "document": document,
    }


TOOLS = [
    define_tool(
        name="dataflow-labels.scan",
        title="Find labeled data reaching sinks",
        description=(
            "Propagate user-defined labels (taint such as network, argv, environment, file) forward over an MLIL "
            "SSA program model supplied by the caller, through assignments, phis, memory and calls between the "
            "supplied functions, and report every call or pseudo-site where labeled data reaches a sink rule "
            "(system, CreateProcessW, printf format, memcpy length, ...). Returns the alerts most severe first, "
            "each with the offending arguments, up to four source-to-sink traces and the comment the plugin "
            "would place at the site; the labeled variables; and the propagation statistics. Uses the plugin's "
            "built-in rules unless a rules document is given. The analysis is static and heuristic: alerts are "
            "leads for review, and results only cover the supplied data."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["bn_functions", "get_il", "bn_ssa_def", "bn_ssa_uses", "bn_callees", "bn_var_refs"],
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                "rules": RULES_SCHEMA,
                "manual_sources": {
                    "type": "array",
                    "maxItems": MAX_MANUAL,
                    "default": [],
                    "description": "Extra sources the analyst marked by hand (the plugin's Add Source Here).",
                    "items": MANUAL_SOURCE_SCHEMA,
                },
                "manual_sinks": {
                    "type": "array",
                    "maxItems": MAX_MANUAL,
                    "default": [],
                    "description": "Calls the analyst marked as sinks (the plugin's Mark as Sink).",
                    "items": MANUAL_SINK_SCHEMA,
                },
                "unknown_calls": {
                    "type": "string",
                    "enum": ["propagate", "drop"],
                    "default": "propagate",
                    "description": "Calls to code not in analysis.functions that no rule describes: propagate "
                    "(default) passes every argument's labels to the result; drop passes none.",
                },
                "unknown_writes": {
                    "type": "boolean",
                    "default": False,
                    "description": "Calls to undescribed unanalysed code pass all argument labels to the memory "
                    "they write (call_sites[].writes). Default false.",
                },
                "traces": {
                    "type": "boolean",
                    "default": True,
                    "description": "Record provenance and return source-to-sink traces (default true).",
                },
                "max_iterations": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 100_000_000,
                    "description": "Node evaluations before the propagation stops (default 5000000).",
                },
                "max_variables": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 2_000_000,
                    "description": "Variables admitted; functions beyond it are skipped (default 2000000).",
                },
                "max_contexts": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 64,
                    "description": "Calling contexts kept per function before widening (default 8).",
                },
                "max_labeled_variables": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": MAX_LISTED_VARIABLES,
                    "default": 100,
                    "description": "Labeled variables to list (default 100; 0 lists none).",
                },
                "offset": {**offset_schema("Index of the first alert to return."), "maximum": MAX_OFFSET},
                "limit": limit_schema(50, 500, "Most alerts to return (default 50, at most 500)."),
            },
            ["analysis"],
        ),
        impl=_scan,
        data_schema=SCAN_DATA_SCHEMA,
    ),
    define_tool(
        name="dataflow-labels.parse_rules",
        title="Parse a dataflow rules document",
        description=(
            "Validate a Dataflow Labels rules document (labels, sources, propagators, sanitizers, sinks) with the "
            "plugin's strict parser and return it in canonical form with per-section counts; without a document, "
            "return the plugin's built-in rules. The returned document can be edited and passed to "
            "dataflow-labels.scan as its rules."
        ),
        requirement=NONE,
        input_schema=object_schema({"rules": RULES_SCHEMA}),
        impl=_parse_rules,
        data_schema=RULES_DATA_SCHEMA,
    ),
]
