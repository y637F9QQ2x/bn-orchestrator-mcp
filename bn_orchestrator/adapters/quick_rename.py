"""Adapter for the quick-rename plugin (Quick Rename): rule-based variable names for decompiled functions.

The plugin's value is its rename engine, which works on a per-function expression model that the plugin
builds from Binary Ninja's High Level IL.  The orchestrator has no Binary Ninja, so the model comes from
the caller (``bn_analysis``); it is the plugin's own documented JSON form of that model
(``quick_rename.core.serialize``, format ``quick-rename/function-model`` version 1) and is read with the
core's ``model_from_dict``.  Nothing here lifts, disassembles or guesses statements from bytes.

Tools:

* ``quick-rename.propose_names`` (bn_analysis): run the engine with the default rules on one or more
  function models -- the same core calls the plugin makes (``rules.default_rules`` ->
  ``engine.RenameEngine.run``), with the same signature layering (built-in list, then the prototypes of the
  called functions from Binary Ninja's types plus parameter names learned from functions renamed earlier in
  the call, then an optional signature file on top).
* ``quick-rename.classify_variables`` (bn_analysis): decide which variables may be renamed
  (``detector.classify_variable``), the decision the plugin makes for every variable.
* ``quick-rename.parse_signatures`` (raw_bytes): read a signature file (C prototypes) the way the plugin
  reads its ``signatureFile`` setting (``signatures.parse_signatures`` on the file's bytes).
* ``quick-rename.resolve_signatures`` (none): look function names up in the built-in signature list
  (``SignatureDB.lookup``), which supplies the parameter and return-value names the rules use.
"""

from __future__ import annotations

import re
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Tuple

from ..errors import AnalysisError, InputError, InternalError, LimitExceededError, UnsupportedBinaryError
from .base import (
    BN_ANALYSIS,
    NONE,
    PATH_SCHEMA,
    RAW_BYTES,
    SAFE_INTEGER,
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

PLUGIN_ID = "quick-rename"
PACKAGE = "quick_rename"

# Bounds of what one call accepts: sized for what a model can relay, all far below the core's own limits
# (quick_rename.core.models: MAX_VARS 65536, MAX_STMTS 200000, MAX_NODES 1000000).
MAX_FUNCTIONS = 64
MAX_VARIABLES = 4096
MAX_PARAMS = 128  # quick_rename.core.signatures.MAX_PARAMS
MAX_STATEMENTS = 20_000
MAX_PROTOTYPES = 4096
MAX_PROTOTYPE_CHARS = 4096
MAX_NAME_CHARS = 1024  # quick_rename.core.models.MAX_NAME_LENGTH
MAX_TYPE_CHARS = 1024  # quick_rename.core.models.MAX_TYPE_LENGTH
MAX_ARCH_CHARS = 64  # quick_rename.core.models.MAX_ARCH_LENGTH
MAX_GENERIC_NAMES = 256
MAX_LOOKUPS = 500
MAX_SKIPS = 1000  # quick_rename.core.engine.MAX_SKIPS: the engine records no more per run
MAX_RULE_ERRORS = 100
MAX_PASSES = 10  # quick_rename.core.engine.MAX_PASSES
MAX_PROBLEMS = 100  # quick_rename.core.signatures.MAX_ERRORS
MAX_SIGNATURE_FILE_BYTES = 8 * 1024 * 1024  # quick_rename.core.signatures.MAX_SIGNATURE_FILE_BYTES
MAX_LOOKUP_KEYS = 16
MAX_REPORTED_PROTOTYPE_PROBLEMS = 10

#: The built-in rules in their default order (quick_rename.core.rules.RULE_NAMES; a test keeps them in step).
RULE_NAMES = (
    "self_signature",
    "resolved_import",
    "string_const",
    "callee_param",
    "return_value",
    "field_source",
    "copy_prop",
    "field_sink",
    "pointer_prefix",
)
NODE_KINDS = ("var", "assign", "call", "field", "addr", "const", "str", "global", "bin", "un")
SOURCES = ("register", "stack", "flag", "other")  # quick_rename.core.detector.SOURCE_*
_IGNORED_PARAMETER_NAMES = frozenset({"this", "This", "self", "_this"})  # as the plugin's Binary Ninja side
_TEXT_BOMS = (b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff", b"\x00\x00\xfe\xff")  # UTF-32 LE starts with FF FE

# ---------------------------------------------------------------------------
# shared schema fragments
# ---------------------------------------------------------------------------

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
TEXT_OR_NULL = {"type": ["string", "null"]}
PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
    "properties": {"items": {"type": "array"}, "total": {"type": "integer", "minimum": 0}},
}
SIGNATURE = {
    "type": "object",
    "required": ["name", "params", "variadic", "return_type", "return_name", "returns_param_index"],
    "properties": {
        "name": {"type": "string"},
        "params": {
            "type": "array",
            "maxItems": MAX_PARAMS,
            "items": {"type": "object", "required": ["name", "decl"],
                      "properties": {"name": TEXT_OR_NULL, "decl": TEXT_OR_NULL}},
        },
        "variadic": {"type": "boolean"},
        "return_type": TEXT_OR_NULL,
        "return_name": TEXT_OR_NULL,
        "returns_param_index": {"type": ["integer", "null"], "minimum": 0},
    },
}


def _name_schema(description: str, max_length: int = MAX_NAME_CHARS) -> Dict[str, Any]:
    return {"type": "string", "minLength": 1, "maxLength": max_length, "description": description}


def _rules_schema() -> Dict[str, Any]:
    properties = {
        name: {"type": "boolean", "description": f"Turn the {name} rule on (true) or off (false)."}
        for name in RULE_NAMES
    }
    return object_schema(
        properties,
        description="Rules to turn on or off by name; unlisted rules keep the plugin's defaults (all on except "
        "pointer_prefix). Rules run in this order, which is also their priority: " + ", ".join(RULE_NAMES) + ".",
    )


# ---------------------------------------------------------------------------
# the core
# ---------------------------------------------------------------------------

def _core(ctx: CallContext) -> SimpleNamespace:
    """The core modules this adapter uses, imported lazily through the contract."""
    return SimpleNamespace(
        errors=ctx.import_core(PLUGIN_ID, PACKAGE, "errors"),
        detector=ctx.import_core(PLUGIN_ID, PACKAGE, "detector"),
        naming=ctx.import_core(PLUGIN_ID, PACKAGE, "naming"),
        signatures=ctx.import_core(PLUGIN_ID, PACKAGE, "signatures"),
        builtin=ctx.import_core(PLUGIN_ID, PACKAGE, "builtin_signatures"),
        serialize=ctx.import_core(PLUGIN_ID, PACKAGE, "serialize"),
        rules=ctx.import_core(PLUGIN_ID, PACKAGE, "rules"),
        engine=ctx.import_core(PLUGIN_ID, PACKAGE, "engine"),
    )


def _or_none(text: Any) -> Optional[str]:
    return text if isinstance(text, str) and text else None


def _signature_json(signature: Any) -> Dict[str, Any]:
    return {
        "name": signature.name,
        "params": [{"name": param.name, "decl": _or_none(param.decl)} for param in signature.params],
        "variadic": bool(signature.variadic),
        "return_type": _or_none(signature.return_type),
        "return_name": signature.return_name,
        "returns_param_index": signature.returns_arg,
    }


# ---------------------------------------------------------------------------
# quick-rename.propose_names
# ---------------------------------------------------------------------------

NODE_GRAMMAR = (
    "One statement of the function in Quick Rename's expression model (the plugin's JSON model format), "
    "transcribed in program order from Binary Ninja's HLIL (get_il with view=hlil, or decompile_function). "
    "Every node is an object whose key 'k' gives its kind: "
    "{k:'var', name} a declared variable; "
    "{k:'assign', dst:<variable name>, src:<node>} for 'x = ...' (HLIL_ASSIGN / HLIL_VAR_INIT to a variable); "
    "{k:'call', target:<callee name, '' when unknown>, args:[<node>...], ret:<variable name or null>, "
    "callee:<variable name, optional: the variable an indirect call goes through>}; "
    "{k:'field', base:<node>, name:<member name>, offset:<integer>} for 'base->name' / 'base.name'; "
    "{k:'addr', expr:<node>} for '&expr'; {k:'const', value:<integer, or decimal / 0x text beyond +-(2**53-1)>}; "
    "{k:'str', value:<string literal text>}; "
    "{k:'global', name:<data symbol name>}; {k:'bin', op:<text>, left:<node>, right:<node>} -- op 'store' "
    "for a store 'left = right' to memory or a member, 'index' for 'left[right]', or the C operator; "
    "{k:'un', op:<text>, expr:<node>} -- op 'deref' for '*expr', 'cast' (also zx, sx, trunc, low_part) for "
    "casts, or the C operator. A call used as a statement is just the call node; 'x = f(a)' is "
    "{k:'assign', dst:'x', src:{k:'call', target:'f', args:[...], ret:null}}. Every variable a node names "
    "must be declared in vars. Leave out control flow (if/while conditions may be added as plain expression "
    "statements) and anything you cannot transcribe; never invent statements."
)

VARIABLE_ITEM = object_schema(
    {
        "name": _name_schema("Variable name exactly as Binary Ninja shows it (rax_1, var_18, arg1, hFile)."),
        "auto": {
            "type": "boolean",
            "description": "True when the name was generated by analysis and may be renamed; false for names a "
            "person chose. Omit it to let the plugin decide from the name and the storage facts below "
            "(as quick-rename.classify_variables does).",
        },
        "type": {"type": ["string", "null"], "maxLength": MAX_TYPE_CHARS,
                 "description": "The variable's C type as Binary Ninja shows it (HANDLE, char*, struct ctx*)."},
        "source": {"type": "string", "enum": list(SOURCES),
                   "description": "Storage kind from bn_stack_frame / bn_var_refs: register, stack, flag or other."},
        "user_defined": {"type": "boolean",
                         "description": "True when a person defined the variable (named or retyped it)."},
        "storage_offset": {"type": "integer", "minimum": -SAFE_INTEGER, "maximum": SAFE_INTEGER,
                           "description": "A stack variable's frame offset from bn_stack_frame (-0x18 is -24)."},
        "storage_registers": {
            "type": "array", "maxItems": 64,
            "items": {"type": "string", "minLength": 1, "maxLength": 64},
            "description": "A register variable's register and its sub-registers (rax, eax, ax, al).",
        },
    },
    ["name"],
    description="One local variable or parameter of the function.",
)

FUNCTION_ITEM = object_schema(
    {
        "name": _name_schema("The function's name from bn_functions (a callee's name is what calls name it)."),
        "address": address_schema("The function's start address (reported back only)."),
        "arch": {"type": "string", "maxLength": MAX_ARCH_CHARS,
                 "description": "Binary Ninja architecture name (x86_64, x86, aarch64, armv7, thumb2, mips32, ppc, "
                 "rv64gc); it decides which register names count as generated. Default: any architecture."},
        "vars": {"type": "array", "maxItems": MAX_VARIABLES, "items": VARIABLE_ITEM,
                 "description": "Every local variable and parameter (bn_stack_frame, plus the register variables "
                 "the HLIL names), each name once."},
        "params": {"type": "array", "maxItems": MAX_PARAMS,
                   "items": {"type": "string", "minLength": 1, "maxLength": MAX_NAME_CHARS},
                   "description": "Names of the parameters, in order (each must be in vars)."},
        "stmts": {"type": "array", "maxItems": MAX_STATEMENTS,
                  "items": {"type": "object", "required": ["k"],
                            "properties": {"k": {"type": "string", "enum": list(NODE_KINDS)}}},
                  "description": NODE_GRAMMAR},
    },
    ["name", "vars", "stmts"],
    description="One function in Quick Rename's expression model.",
)

PROPOSE_ANALYSIS_SCHEMA = object_schema(
    {
        "functions": {
            "type": "array",
            "minItems": 1,
            "maxItems": MAX_FUNCTIONS,
            "items": FUNCTION_ITEM,
            "description": "The functions to name. For each: its name and arch (bn_functions / function_at), its "
            "variables (bn_stack_frame, bn_var_refs) and its HLIL statements (get_il view=hlil) transcribed into "
            "the expression model. List callees before their callers: a function's parameter names found here "
            "are then used for the calls of later functions, as the plugin's Rename All Functions does.",
        },
        "callee_prototypes": {
            "type": "array",
            "maxItems": MAX_PROTOTYPES,
            "items": {"type": "string", "minLength": 1, "maxLength": MAX_PROTOTYPE_CHARS},
            "description": "Optional C prototypes of called functions as Binary Ninja types them (the first line of "
            "decompile_function of the callee, an import's type from list_imports, or get_type_info of a "
            "function-pointer type), for example 'HANDLE CreateFileW(LPCWSTR lpFileName, DWORD dwDesiredAccess)'. "
            "They are layered over the built-in list of C library and Windows API names.",
        },
    },
    ["functions"],
    description="Function models transcribed from Binary Ninja's HLIL.",
)

RENAME = {
    "type": "object",
    "required": ["old", "new", "rules", "evidence"],
    "properties": {
        "old": {"type": "string", "description": "The variable's current (auto-generated) name."},
        "new": {"type": "string", "description": "The name the rules propose for it."},
        "rules": {"type": "array", "items": {"type": "string"},
                  "description": "Names of the rules that agreed on the new name, highest priority first."},
        "evidence": {"type": "array", "items": TEXT_OR_NULL,
                     "description": "One short evidence string per rule (the call, constant or member it fired on); "
                     "an entry is null when the rule gave none."},
    },
}
#: The reasons the engine records for a skipped proposal (quick_rename.core.engine SKIP_* constants). Used in
#: the reason field's description; not an enum, since the adapter relays the core's string verbatim.
SKIP_REASONS = [
    "unknown variable",
    "variable was named by a person",
    "no usable name after sanitising",
    "name looks generated",
    "no unique name available",
    "proposal is not a pair of strings",
]
SKIP_ITEM = {
    "type": "object",
    "required": ["rule", "variable", "proposed", "reason"],
    "properties": {
        "rule": {"type": "string", "description": "Name of the rule that proposed the name."},
        "variable": {"type": "string", "description": "The variable the proposal was for."},
        "proposed": {"type": "string", "description": "The name the rule proposed but that was not applied."},
        "reason": {"type": "string",
                   "description": "Why the proposal was not applied, as the engine phrases it; usually one of: "
                   + ", ".join(SKIP_REASONS) + "."},
    },
}
LEARNED_SIGNATURE = {
    "anyOf": [
        {"type": "null"},
        {
            "type": "object",
            "required": ["name", "params"],
            "properties": {
                "name": {"type": "string", "description": "The function's name."},
                "params": {"type": "array", "items": TEXT_OR_NULL,
                           "description": "The function's parameter names after the run, in order, for its callers; "
                           "an entry is null when the parameter has no usable name."},
            },
        },
    ],
    "description": "The function's own learned signature (name and parameter names) reused at its callers, or null "
    "when none was learned or learn_signatures is off.",
}
FUNCTION_RESULT = {
    "type": "object",
    "required": ["function", "address", "arch", "variables", "renames", "kept", "skipped", "rule_errors",
                 "passes", "converged", "learned_signature"],
    "properties": {
        "function": {"type": "string", "description": "The function's name."},
        "address": {"anyOf": [HEX, {"type": "null"}],
                    "description": "The function's start address as a 0x hex string, echoed back; null when none was given."},
        "arch": dict(TEXT_OR_NULL, description="The function's Binary Ninja architecture name, or null."),
        "variables": {"type": "object", "required": ["total", "renamable", "classified"],
                      "properties": {
                          "total": {"type": "integer", "minimum": 0, "description": "Number of variables in the model."},
                          "renamable": {"type": "integer", "minimum": 0,
                                        "description": "How many of them the plugin may rename."},
                          "classified": {"type": "integer", "minimum": 0,
                                         "description": "How many had no supplied 'auto' flag, so the plugin "
                                         "classified them from the name and storage facts."}}},
        "renames": {"type": "array", "maxItems": MAX_VARIABLES, "items": RENAME,
                    "description": "The proposed renames for this function."},
        "kept": {"type": "array", "maxItems": MAX_VARIABLES, "items": {"type": "string"},
                 "description": "Names a rule confirmed as already good and left unchanged."},
        "skipped": {"type": "array", "maxItems": MAX_SKIPS, "items": SKIP_ITEM,
                    "description": "Proposals the engine recorded but did not apply, with the reason."},
        "rule_errors": {"type": "array", "maxItems": MAX_RULE_ERRORS, "items": {"type": "string"},
                        "description": "Human-readable errors a rule raised (the other rules still ran)."},
        "passes": {"type": "integer", "minimum": 0, "maximum": MAX_PASSES,
                   "description": "Number of fixed-point passes the engine ran."},
        "converged": {"type": "boolean",
                      "description": "True when the engine reached a fixed point before the pass limit."},
        "learned_signature": LEARNED_SIGNATURE,
    },
}
PROPOSE_DATA_SCHEMA = {
    "type": "object",
    "required": ["functions", "summary", "configuration", "signatures"],
    "properties": {
        "functions": {**PAGE, "properties": {**PAGE["properties"],
                                             "items": {"type": "array", "items": FUNCTION_RESULT}}},
        "summary": {"type": "object", "required": ["functions", "renames", "unconverged"],
                    "properties": {
                        "functions": {"type": "integer", "minimum": 0, "description": "Number of functions processed."},
                        "renames": {"type": "integer", "minimum": 0,
                                    "description": "Total renames proposed across all functions."},
                        "unconverged": {"type": "integer", "minimum": 0,
                                        "description": "Functions whose engine stopped at the pass limit before "
                                        "converging."}}},
        "configuration": {"type": "object", "required": ["rules", "return_fallback", "max_passes",
                                                          "resolved_prefix", "copy_backward", "learn_signatures"],
                          "properties": {
                              "rules": {"type": "object", "additionalProperties": {"type": "boolean"},
                                        "properties": {name: {"type": "boolean"} for name in RULE_NAMES},
                                        "description": "Each built-in rule mapped to whether it ran (true) or was "
                                        "off (false), keyed by rule name."},
                              "return_fallback": {"type": "boolean",
                                                  "description": "Whether an unnamed result was named <function>_result."},
                              "max_passes": {"type": "integer", "minimum": 1, "maximum": MAX_PASSES,
                                             "description": "The pass limit the engine ran with."},
                              "resolved_prefix": {"type": "string",
                                                  "description": "Prefix used for variables holding a function looked "
                                                  "up by name."},
                              "copy_backward": {"type": "boolean",
                                                "description": "Whether the source of a copy was named after its "
                                                "named destination."},
                              "learn_signatures": {"type": "boolean",
                                                   "description": "Whether parameter names learned for a function "
                                                   "were used at the calls of later functions."}}},
        "signatures": {"type": "object", "required": ["builtin", "callee_prototypes", "signature_file", "learned"],
                       "properties": {
                           "builtin": {"type": "integer", "minimum": 0,
                                       "description": "Number of built-in signatures available."},
                           "callee_prototypes": {"type": "integer", "minimum": 0,
                                                 "description": "Usable supplied callee prototypes (those with a "
                                                 "parameter name that does not look generated for the function's arch)."},
                           "signature_file": {"type": ["integer", "null"], "minimum": 0,
                                              "description": "Signatures read from the supplied signature file, or "
                                              "null when no signature_path was given."},
                           "learned": {"type": "integer", "minimum": 0,
                                       "description": "Signatures learned from functions renamed earlier in this run."}}},
    },
}


def _where(index: int) -> str:
    return f"analysis.functions[{index}]"


def _parse_callee_prototypes(core: SimpleNamespace, prototypes: List[str], ctx: CallContext) -> List[Any]:
    """Every signature the callers' prototypes declare (unfiltered), at most MAX_PROTOTYPES in all."""
    parsed: List[Any] = []
    problems: List[str] = []
    for index, text in enumerate(prototypes):
        ctx.check()  # 4096 prototypes of 4096 characters take a while to parse
        result = core.signatures.parse_signatures(text)  # never raises in lenient mode for schema-bounded text
        problems += [f"analysis.callee_prototypes[{index}]: {issue}" for issue in result.errors]
        if not result.signatures and not result.errors:
            problems.append(f"analysis.callee_prototypes[{index}]: not a function prototype")
        parsed.extend(result.signatures)
        if len(parsed) > MAX_PROTOTYPES:
            # one entry may hold several prototypes; the total stays far below the core's MAX_SIGNATURES
            raise LimitExceededError(
                f"analysis.callee_prototypes declares more than {MAX_PROTOTYPES} prototypes (reached at entry "
                f"{index}); give each called function's prototype once",
                details={"max_prototypes": MAX_PROTOTYPES},
            )
    if problems:
        shown = "; ".join(problems[:MAX_REPORTED_PROTOTYPE_PROBLEMS])
        more = len(problems) - MAX_REPORTED_PROTOTYPE_PROBLEMS
        ctx.warn(f"{len(problems)} callee prototype problem(s) were skipped: {shown}"
                 + (f"; and {more} more" if more > 0 else ""))
    return parsed


def _callee_signatures(core: SimpleNamespace, parsed: List[Any], arch: str) -> List[Any]:
    """The parsed prototypes filtered the way the plugin filters Binary Ninja's types of called functions.

    As ``quick_rename.bn_adapter`` (``_signature``): a parameter name that is no identifier, longer than 256
    characters, an object pointer (this, self) or a name that looks generated for the calling function's
    architecture says nothing and is dropped; a prototype left without any parameter name is ignored.
    """
    found: List[Any] = []
    for signature in parsed:
        params = []
        named = 0
        for param in signature.params:
            name = param.name
            if (
                not name
                or not core.naming.is_identifier(name)
                or len(name) > 256
                or name in _IGNORED_PARAMETER_NAMES
                or core.detector.is_auto_name(name, arch)
            ):
                params.append(core.signatures.Param(None, param.decl))
            else:
                params.append(param)
                named += 1
        if named:  # a type without parameter names says nothing the rules can use
            # same name, arity and return facts as the parsed (already validated) signature: cannot fail
            found.append(core.signatures.Signature(signature.name, tuple(params), signature.variadic,
                                                   signature.return_type, signature.return_name,
                                                   signature.returns_arg))
    return found


class _Interrupted(BaseException):
    """Raised inside the engine when the call is cancelled or out of time.

    A ``BaseException`` on purpose: the engine records an ``Exception`` from a rule as a rule error and goes
    on, so only this reaches the adapter, which turns it into the ``timeout`` / ``cancelled`` envelope.
    """


class _StoppableRule:
    """A core rule that refuses to run once the call should stop (the engine runs up to 10 x 9 rules)."""

    __slots__ = ("_rule", "_should_stop", "name", "enabled")

    def __init__(self, rule: Any, should_stop: Any) -> None:
        self._rule = rule
        self._should_stop = should_stop
        self.name = rule.name
        self.enabled = getattr(rule, "enabled", True)

    def apply(self, view: Any) -> Any:
        if self._should_stop():
            raise _Interrupted()
        return self._rule.apply(view)


def _signature_file(core: SimpleNamespace, ctx: CallContext, path: str) -> Tuple[Any, int]:
    """The signature file's prototypes (read through the secure loader) and their number."""
    binary = ctx.load(path)
    if binary.size > MAX_SIGNATURE_FILE_BYTES:
        raise LimitExceededError(
            f"the signature file {binary.name} is {binary.size} bytes; Quick Rename reads at most "
            f"{MAX_SIGNATURE_FILE_BYTES} bytes",
            details={"max_bytes": MAX_SIGNATURE_FILE_BYTES},
        )
    _require_text(binary)
    result = _read_signatures(core, binary)
    _require_a_prototype(binary, result)
    if result.error_count:
        first = "; ".join(str(issue) for issue in result.errors[:3])
        ctx.warn(f"the signature file {binary.name} has {result.error_count} malformed prototype(s), which were "
                 f"skipped: {first}")
    return result.signatures, len(result.signatures)


def _require_a_prototype(binary: Any, result: Any) -> None:
    """Refuse a signature file the core read no prototype from although it found problems (every prototype is
    malformed, or the file holds more tokens than the core reads before the first complete one)."""
    if result.error_count and not result.signatures:
        first = "; ".join(str(issue) for issue in result.errors[:3])
        raise AnalysisError(
            f"no prototype could be read from {binary.name}: {result.error_count} problem(s), first: {first}",
            details={"problems": result.error_count},
        )


def _read_signatures(core: SimpleNamespace, binary: Any) -> Any:
    """``core.signatures.parse_signatures`` of a file, lenient as the plugin reads it: malformed prototypes are
    reported and skipped, and beyond the core's token cap the prototypes completed before it are used and the
    rest is reported.  A ParseError the core still raises (input it cannot decode at all) is the file's problem,
    not a defect."""
    try:
        return core.signatures.parse_signatures(binary.data)
    except core.errors.ParseError as exc:
        raise AnalysisError(f"the signature file {binary.name} cannot be read: {exc}",
                            details={"format": binary.format}) from None


def _model(core: SimpleNamespace, function: Dict[str, Any], index: int) -> Tuple[Any, int, int]:
    """(FuncModel, variables classified by the plugin, renamable variables) for one supplied function."""
    arch = function.get("arch", "")
    params = list(function.get("params", []))
    positions = {name: position for position, name in reversed(list(enumerate(params)))}
    variables = []
    classified = 0
    renamable = 0
    for item in function["vars"]:
        name = item["name"]
        auto = item.get("auto")
        if auto is None:
            classified += 1
            auto = core.detector.classify_variable(
                name,
                arch,
                source=item.get("source"),
                storage_registers=tuple(item.get("storage_registers", ())),
                user_defined=item.get("user_defined"),
                storage_offset=item.get("storage_offset"),
                parameter_index=positions.get(name, -1),
            )
        renamable += bool(auto)
        entry: Dict[str, Any] = {"name": name, "auto": bool(auto)}
        if item.get("type") is not None:
            entry["type"] = item["type"]
        variables.append(entry)
    document = {
        "format": core.serialize.FORMAT_ID,
        "version": core.serialize.FORMAT_VERSION,
        "name": function["name"],
        "arch": arch,
        "vars": variables,
        "params": params,
        "stmts": _text_constants(function["stmts"]),
    }
    try:
        model = core.serialize.model_from_dict(document)
    except core.errors.QuickRenameError as exc:
        raise InputError(f"{_where(index)} is not a valid function model: {exc}",
                         details={"function": function["name"]}) from None
    return model, classified, renamable


#: A constant written as text (JSON integers in arguments stop at +-(2**53-1); a 64-bit constant is text).
_CONSTANT_TEXT = re.compile(r"^-?(0[xX][0-9a-fA-F]{1,16}|[0-9]{1,20})$")


def _text_constants(node: Any) -> Any:
    """Model statements with each ``{k:'const'}`` value given as decimal or ``0x`` text replaced by its integer
    (the core takes integers; anything else stays as it is, for the core to report)."""
    if isinstance(node, list):
        return [_text_constants(item) for item in node]
    if not isinstance(node, dict):
        return node
    result = {key: _text_constants(value) for key, value in node.items()}
    value = result.get("value")
    if result.get("k") == "const" and isinstance(value, str) and _CONSTANT_TEXT.match(value.strip()):
        text = value.strip()
        digits = text.lstrip("-")
        number = int(digits, 16) if digits[:2].lower() == "0x" else int(digits, 10)
        result["value"] = -number if text.startswith("-") else number
    return result


def _learned(core: SimpleNamespace, model: Any, result: Any) -> Optional[Any]:
    """The function's own parameter names after the run, for its callers (as the plugin learns them)."""
    mapping = result.mapping
    params = []
    named = 0
    for var in model.params[:MAX_PARAMS]:
        name = mapping.get(var.name, var.name)
        # this/self name the object, not the caller's argument: the plugin's _learned_signature drops them too
        if (core.naming.is_identifier(name) and len(name) <= 256 and name not in _IGNORED_PARAMETER_NAMES
                and not core.detector.is_auto_name(name, model.arch)):
            params.append(core.signatures.Param(name, ""))
            named += 1
        else:
            params.append(core.signatures.Param(None, ""))
    if not named:
        return None
    try:
        return core.signatures.Signature(model.name, tuple(params))
    except core.errors.ModelError:  # a name the signature format cannot hold (unprintable, too long)
        return None


def _function_result(function: Dict[str, Any], model: Any, result: Any, classified: int, renamable: int,
                     learned: Optional[Any], ctx: CallContext) -> Dict[str, Any]:
    label = model.name
    if not result.converged:
        ctx.warn(f"{label}: the engine stopped at the pass limit ({result.passes} passes) before converging; "
                 "running it again on the renamed model can refine the names")
    if result.errors:
        ctx.warn(f"{label}: {len(result.errors)} rule error(s) were recorded (see rule_errors); the other rules ran")
    if len(result.skipped) >= MAX_SKIPS:
        ctx.mark_truncated(f"{label}: the engine records at most {MAX_SKIPS} skipped proposals; more were dropped")
    if not renamable:
        ctx.warn(f"{label}: no variable may be renamed (every variable has auto=false or a name that does not look "
                 "generated), so nothing can be proposed")
    address = function.get("address")
    return {
        "function": model.name,
        "address": None if address is None else hex_address(parse_address(address, "address")),
        "arch": model.arch or None,
        "variables": {"total": len(model.vars), "renamable": renamable, "classified": classified},
        "renames": [
            {"old": item.old, "new": item.new, "rules": list(item.rules),
             "evidence": [_or_none(text) for text in item.evidence]}
            for item in result.renames
        ],
        "kept": list(result.kept),
        "skipped": [{"rule": item.rule, "variable": item.var, "proposed": item.wanted, "reason": item.reason}
                    for item in result.skipped[:MAX_SKIPS]],
        "rule_errors": list(result.errors[:MAX_RULE_ERRORS]),
        "passes": result.passes,
        "converged": bool(result.converged),
        "learned_signature": None if learned is None else {
            "name": learned.name, "params": [param.name for param in learned.params]},
    }


def _propose_names(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    core = _core(ctx)
    analysis = args["analysis"]
    functions = analysis["functions"]
    enabled = dict(core.rules.DEFAULT_ENABLED)
    enabled.update(args.get("rules", {}))
    builtin = core.builtin.BUILTIN_SIGNATURES
    parsed_prototypes = _parse_callee_prototypes(core, analysis.get("callee_prototypes", []), ctx)
    callee_by_arch: Dict[str, List[Any]] = {}
    file_signatures: Tuple[Any, ...] = ()
    file_count: Optional[int] = None
    if "signature_path" in args:
        file_signatures, file_count = _signature_file(core, ctx, args["signature_path"])
    learned: Dict[str, Any] = {}
    results = []
    total_renames = 0
    unconverged = 0
    for index, function in enumerate(functions):
        ctx.check()
        model, classified, renamable = _model(core, function, index)
        callee = callee_by_arch.get(model.arch)
        if callee is None:
            callee = callee_by_arch[model.arch] = _callee_signatures(core, parsed_prototypes, model.arch)
        layer = list(callee)
        if args["learn_signatures"]:
            targets = sorted({call.target for call in model.calls() if call.target})
            layer += [learned[target] for target in targets if target in learned]
        database = builtin.layered(layer) if layer else builtin
        if file_signatures:
            database = database.layered(file_signatures)  # the signature file wins, as in the plugin
        rules = core.rules.default_rules(
            database,
            enabled=enabled,
            return_fallback=args["return_fallback"],
            generic_names=args.get("generic_names"),
            resolved_prefix=args["resolved_prefix"],
            copy_backward=args["copy_backward"],
        )
        stoppable = [_StoppableRule(rule, ctx.should_stop) for rule in rules]
        try:
            result = core.engine.RenameEngine(stoppable, max_passes=args["max_passes"]).run(model)
        except _Interrupted:
            ctx.check()  # raises timeout or cancelled
            raise InternalError("the rename engine was interrupted without a reason") from None  # pragma: no cover
        try:
            core.engine.check_result(model, result)  # the engine's own guarantees, checked on every answer
        except core.errors.ModelError as exc:
            raise InternalError(f"the rename engine broke its guarantees on {_where(index)}: {exc}") from None
        own = _learned(core, model, result) if args["learn_signatures"] else None
        if own is not None:
            learned[own.name] = own
        results.append(_function_result(function, model, result, classified, renamable, own, ctx))
        total_renames += len(result.renames)
        unconverged += not result.converged
    if not total_renames:
        ctx.warn("no new names were found in the supplied data; statements missing from the models (unread calls, "
                 "omitted assignments) can hide names the plugin would give")
    return ToolResult({
        "functions": ctx.page(results, args["offset"], args["limit"]),
        "summary": {"functions": len(results), "renames": total_renames, "unconverged": unconverged},
        "configuration": {
            "rules": {name: bool(enabled.get(name, False)) for name in core.rules.RULE_NAMES},
            "return_fallback": args["return_fallback"],
            "max_passes": args["max_passes"],
            "resolved_prefix": args["resolved_prefix"],
            "copy_backward": args["copy_backward"],
            "learn_signatures": args["learn_signatures"],
        },
        "signatures": {
            "builtin": len(builtin),
            # usable prototypes (with a parameter name that does not look generated for the function's arch)
            "callee_prototypes": max(len(found) for found in callee_by_arch.values()),
            "signature_file": file_count,
            "learned": len(learned),
        },
    })


# ---------------------------------------------------------------------------
# quick-rename.classify_variables
# ---------------------------------------------------------------------------

CLASSIFY_ANALYSIS_SCHEMA = object_schema(
    {
        "arch": {"type": "string", "maxLength": MAX_ARCH_CHARS,
                 "description": "Binary Ninja architecture name of the function (bn_functions / get_binary_status), "
                 "for example x86_64 or aarch64. Default: any architecture."},
        "variables": {
            "type": "array",
            "minItems": 1,
            "maxItems": MAX_VARIABLES,
            "description": "The function's variables: names and storage facts from bn_stack_frame (stack offsets, "
            "parameters) and bn_var_refs / get_il (register variables).",
            "items": object_schema(
                {
                    "name": _name_schema("Variable name exactly as Binary Ninja shows it."),
                    "source": {"type": "string", "enum": list(SOURCES),
                               "description": "Storage kind: register, stack, flag or other. Omit when unknown."},
                    "user_defined": {"type": "boolean",
                                     "description": "True when a person defined the variable. Omit when unknown."},
                    "storage_offset": {"type": "integer", "minimum": -SAFE_INTEGER, "maximum": SAFE_INTEGER,
                                       "description": "A stack variable's frame offset (-0x18 is -24)."},
                    "storage_registers": {"type": "array", "maxItems": 64,
                                          "items": {"type": "string", "minLength": 1, "maxLength": 64},
                                          "description": "A register variable's register and sub-registers."},
                    "parameter_index": {"type": "integer", "minimum": -1, "maximum": 65535,
                                        "description": "Zero-based parameter position; -1 for a local variable."},
                },
                ["name"],
            ),
        },
    },
    ["variables"],
    description="Variables of one function as Binary Ninja reports them.",
)

CLASSIFY_DATA_SCHEMA = {
    "type": "object",
    "required": ["arch", "arch_family", "variables", "summary"],
    "properties": {
        "arch": TEXT_OR_NULL,
        "arch_family": TEXT_OR_NULL,
        "variables": {**PAGE, "properties": {**PAGE["properties"], "items": {"type": "array", "items": {
            "type": "object", "required": ["name", "renamable", "generated_name", "decided_by"],
            "properties": {"renamable": {"type": "boolean"}, "generated_name": {"type": "boolean"},
                           "decided_by": {"enum": ["storage", "name"]}}}}}},
        "summary": {"type": "object", "required": ["total", "renamable"],
                    "properties": {
                        "total": {"type": "integer", "minimum": 0, "description": "Number of variables classified."},
                        "renamable": {"type": "integer", "minimum": 0,
                                      "description": "How many of them may be renamed."}}},
    },
}


def _classify_variables(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    detector = ctx.import_core(PLUGIN_ID, PACKAGE, "detector")
    analysis = args["analysis"]
    arch = analysis.get("arch", "")
    rows = []
    unsourced = []  # user_defined false but no source: the core decides by the name and ignores improve_auto_names
    for item in analysis["variables"]:
        name = item["name"]
        if args["improve_auto_names"] and item.get("source") is None and item.get("user_defined") is False:
            unsourced.append(name)
        renamable = detector.classify_variable(
            name,
            arch,
            source=item.get("source"),
            storage_registers=tuple(item.get("storage_registers", ())),
            user_defined=item.get("user_defined"),
            improve_auto_names=args["improve_auto_names"],
            storage_offset=item.get("storage_offset"),
            parameter_index=item.get("parameter_index"),
        )
        rows.append({
            "name": name,
            "renamable": bool(renamable),
            "generated_name": bool(detector.is_auto_name(name, arch)),
            "decided_by": "storage" if item.get("source") is not None else "name",
        })
    if unsourced:
        shown = ", ".join(unsourced[:5]) + (f" and {len(unsourced) - 5} more" if len(unsourced) > 5 else "")
        ctx.warn(f"improve_auto_names needs each variable's source as well as user_defined: false; it was not "
                 f"applied to {len(unsourced)} variable(s) without a source, decided by the name alone: {shown}")
    return {
        "arch": arch or None,
        "arch_family": detector.normalize_arch(arch) or None,
        "variables": ctx.page(rows, args["offset"], args["limit"]),
        "summary": {"total": len(rows), "renamable": sum(row["renamable"] for row in rows)},
    }


# ---------------------------------------------------------------------------
# quick-rename.parse_signatures
# ---------------------------------------------------------------------------

PARSE_DATA_SCHEMA = {
    "type": "object",
    "required": ["file", "signatures", "problems", "summary"],
    "properties": {
        "file": {"type": "object", "required": ["name", "size", "sha256"],
                 "properties": {
                     "name": {"type": "string", "description": "The file name."},
                     "size": {"type": "integer", "minimum": 0, "description": "The file size in bytes."},
                     "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$",
                                "description": "SHA-256 of the file as a 64-character lowercase hex string."}}},
        "signatures": {**PAGE, "properties": {**PAGE["properties"], "items": {"type": "array", "items": {
            "type": "object", "required": ["signature", "overrides_builtin"],
            "properties": {"signature": SIGNATURE,
                           "overrides_builtin": {"type": "boolean",
                                                 "description": "True when this prototype replaces a built-in entry "
                                                 "of the same name."}}}}}},
        "problems": {"type": "array", "maxItems": MAX_PROBLEMS, "items": {
            "type": "object", "required": ["line", "column", "message"],
            "properties": {
                "line": {"type": "integer", "minimum": 0, "description": "1-based line of the malformed prototype."},
                "column": {"type": "integer", "minimum": 0, "description": "1-based column of the problem."},
                "message": {"type": "string", "description": "What was wrong with the prototype."}}}},
        "summary": {"type": "object", "required": ["signatures", "problems", "ignored_declarations",
                                                    "overrides_builtin"],
                    "properties": {
                        "signatures": {"type": "integer", "minimum": 0, "description": "Number of prototypes read."},
                        "problems": {"type": "integer", "minimum": 0,
                                     "description": "Number of malformed prototypes found (may exceed the listed problems)."},
                        "ignored_declarations": {"type": "integer", "minimum": 0,
                                                 "description": "Non-prototype declarations (variables, typedefs) that were skipped."},
                        "overrides_builtin": {"type": "integer", "minimum": 0,
                                              "description": "How many prototypes override a built-in entry."}}},
    },
}


def _require_text(binary: Any) -> None:
    """A signature file is text: refuse executables and NUL-bearing data without a byte-order mark."""
    if binary.format in ("pe", "mz", "elf", "macho", "macho_fat"):
        raise UnsupportedBinaryError(
            f"{binary.name} is an executable ({binary.format}), not a signature file (C prototypes as text)",
            details={"format": binary.format},
        )
    data = binary.data
    if b"\x00" in data and not data.startswith(_TEXT_BOMS):
        raise UnsupportedBinaryError(
            f"{binary.name} contains NUL bytes and no byte-order mark; a signature file is UTF-8 text "
            "(or UTF-16/UTF-32 with a byte-order mark)",
            details={"format": binary.format},
        )


def _parse_signatures(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    binary = ctx.binary
    if binary.size > MAX_SIGNATURE_FILE_BYTES:
        raise LimitExceededError(
            f"{binary.name} is {binary.size} bytes; Quick Rename reads signature files of at most "
            f"{MAX_SIGNATURE_FILE_BYTES} bytes",
            details={"max_bytes": MAX_SIGNATURE_FILE_BYTES},
        )
    _require_text(binary)
    core = _core(ctx)
    result = _read_signatures(core, binary)  # lenient: problems are reported, the readable prototypes kept
    _require_a_prototype(binary, result)
    builtin = core.builtin.BUILTIN_SIGNATURES
    rows = [{"signature": _signature_json(signature), "overrides_builtin": builtin.get(signature.name) is not None}
            for signature in result.signatures]
    if not rows:
        ctx.warn(f"{binary.name} declares no function prototype")
    if result.error_count > len(result.errors):
        ctx.mark_truncated(f"only the first {len(result.errors)} of {result.error_count} problems are listed")
    elif result.error_count:
        ctx.warn(f"{result.error_count} malformed prototype(s) were skipped (see problems)")
    return ToolResult({
        "file": {"name": binary.name, "size": binary.size, "sha256": binary.sha256},
        "signatures": ctx.page(rows, args["offset"], args["limit"]),
        "problems": [{"line": issue.line, "column": issue.column, "message": issue.message}
                     for issue in result.errors[:MAX_PROBLEMS]],
        "summary": {
            "signatures": len(rows),
            "problems": result.error_count,
            "ignored_declarations": result.ignored,
            "overrides_builtin": sum(row["overrides_builtin"] for row in rows),
        },
    })


# ---------------------------------------------------------------------------
# quick-rename.resolve_signatures
# ---------------------------------------------------------------------------

RESOLVE_DATA_SCHEMA = {
    "type": "object",
    "required": ["results", "summary"],
    "properties": {
        "results": {"type": "array", "maxItems": MAX_LOOKUPS, "items": {
            "type": "object", "required": ["query", "found", "lookup_keys", "signature"],
            "properties": {
                "query": {"type": "string", "description": "The function name that was looked up."},
                "found": {"type": "boolean", "description": "True when a built-in signature matched."},
                "lookup_keys": {"type": "array", "maxItems": MAX_LOOKUP_KEYS, "items": {"type": "string"},
                                "description": "The decorated/variant keys that were tried, in order."},
                "signature": {"anyOf": [{"type": "null"}, SIGNATURE],
                              "description": "The matched signature, or null when not found."},
            }}},
        "summary": {"type": "object", "required": ["queried", "found", "builtin_signatures"],
                    "properties": {
                        "queried": {"type": "integer", "minimum": 0, "description": "Number of names looked up."},
                        "found": {"type": "integer", "minimum": 0, "description": "How many matched a built-in signature."},
                        "builtin_signatures": {"type": "integer", "minimum": 0,
                                               "description": "Total built-in signatures available."}}},
    },
}


def _resolve_signatures(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    signatures = ctx.import_core(PLUGIN_ID, PACKAGE, "signatures")
    builtin = ctx.import_core(PLUGIN_ID, PACKAGE, "builtin_signatures").BUILTIN_SIGNATURES
    results = []
    for name in args["names"]:
        signature = builtin.lookup(name)
        results.append({
            "query": name,
            "found": signature is not None,
            "lookup_keys": list(signatures.candidate_keys(name))[:MAX_LOOKUP_KEYS],
            "signature": None if signature is None else _signature_json(signature),
        })
    found = sum(item["found"] for item in results)
    if not found:
        ctx.warn("none of the names is in the built-in signature list; Binary Ninja's own types of those functions "
                 "(callee_prototypes of quick-rename.propose_names) or a signature file can supply them")
    return {"results": results, "summary": {"queried": len(results), "found": found, "builtin_signatures": len(builtin)}}


# ---------------------------------------------------------------------------
# the tools
# ---------------------------------------------------------------------------

TOOLS = [
    define_tool(
        name="quick-rename.propose_names",
        title="Propose variable names for decompiled functions",
        description=(
            "Propose meaningful names for the auto-named variables (rax_1, var_18, arg2) of one or more functions, "
            "with Quick Rename's deterministic rules: entry-point parameters, GetProcAddress/dlsym results, string "
            "constants, parameter names of called functions, return values, structure members, copies and pointer "
            "prefixes. Returns, per function, each rename (old, new, the rules and the evidence), the variables a "
            "rule confirmed, skipped proposals with reasons, rule errors and whether the engine converged. Nothing "
            "is written to Binary Ninja: apply the names with rename_single_variable / rename_multi_variables."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["get_il", "decompile_function", "bn_stack_frame", "bn_var_refs", "bn_functions", "function_at",
                    "list_imports", "get_type_info"],
        input_schema=object_schema(
            {
                "analysis": PROPOSE_ANALYSIS_SCHEMA,
                "rules": _rules_schema(),
                "return_fallback": {"type": "boolean", "default": True,
                                    "description": "Name a function's otherwise unnamed result <function>_result "
                                    "(default true)."},
                "max_passes": {"type": "integer", "minimum": 1, "maximum": MAX_PASSES, "default": MAX_PASSES,
                               "description": f"Most fixed-point passes of the engine (default {MAX_PASSES})."},
                "resolved_prefix": {"type": "string", "maxLength": 64, "default": "pfn",
                                    "description": "Prefix of variables holding a function looked up by name "
                                    "(pfnVirtualAlloc; default pfn; empty names them after the function)."},
                "copy_backward": {"type": "boolean", "default": True,
                                  "description": "Also name the source of a copy after its named destination "
                                  "(default true)."},
                "generic_names": {"type": "array", "maxItems": MAX_GENERIC_NAMES,
                                  "items": {"type": "string", "minLength": 1, "maxLength": 128},
                                  "description": "Replace the plugin's list of generic parameter names (hObject, "
                                  "buf, src ...) that a more specific parameter name beats."},
                "learn_signatures": {"type": "boolean", "default": True,
                                     "description": "Use the parameter names found for a function at the calls of "
                                     "the functions listed after it (default true)."},
                "signature_path": dict(PATH_SCHEMA, description=(
                    "Optional signature file (C prototypes, optionally with '-> name' or '-> =param' after the "
                    "parameter list) whose entries win over every other source, as the plugin's signatureFile "
                    "setting; absolute path inside BN_ORCH_ALLOWED_ROOTS.")),
                "offset": offset_schema("Index of the first function result to return."),
                "limit": limit_schema(20, MAX_FUNCTIONS, "Most function results to return (default 20)."),
            },
            ["analysis"],
        ),
        impl=_propose_names,
        data_schema=PROPOSE_DATA_SCHEMA,
    ),
    define_tool(
        name="quick-rename.classify_variables",
        title="Classify which variables may be renamed",
        description=(
            "Decide, for each variable of a function, whether its name was generated by analysis and may be renamed "
            "(var_18 on the stack at -0x18, rax_1 in a register, arg2) or was chosen by a person, using the name, "
            "the architecture's register names and the storage facts supplied. Returns each variable's verdict, "
            "whether its name looks generated on its own, and what decided."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["bn_stack_frame", "bn_var_refs", "get_il", "bn_functions"],
        input_schema=object_schema(
            {
                "analysis": CLASSIFY_ANALYSIS_SCHEMA,
                "improve_auto_names": {"type": "boolean", "default": False,
                                       "description": "Also allow variables nobody defined whose names analysis "
                                       "gave without looking generated (the plugin's renameAnalysisNames setting; "
                                       "needs source and user_defined: false)."},
                "offset": offset_schema("Index of the first variable to return."),
                "limit": limit_schema(200, MAX_VARIABLES, "Most variables to return (default 200)."),
            },
            ["analysis"],
        ),
        impl=_classify_variables,
        data_schema=CLASSIFY_DATA_SCHEMA,
    ),
    define_tool(
        name="quick-rename.parse_signatures",
        title="Parse a Quick Rename signature file",
        description=(
            "Read a Quick Rename signature file -- C prototypes, a header file works as it is, with optional "
            "'-> name' (the name of the variable receiving the return value) or '-> =param' (the function returns "
            "that parameter) -- and return the signatures it declares (parameter names, return-value naming, "
            "whether each overrides a built-in entry) and the malformed prototypes with line and column."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "offset": offset_schema("Index of the first signature to return."),
                "limit": limit_schema(100, 1000, "Most signatures to return (default 100)."),
            },
            ["path"],
        ),
        impl=_parse_signatures,
        data_schema=PARSE_DATA_SCHEMA,
    ),
    define_tool(
        name="quick-rename.resolve_signatures",
        title="Look up built-in parameter names of functions",
        description=(
            "Look function names up in Quick Rename's built-in signature list (C library, POSIX and Windows API), "
            "the way its rules do: decorations (__imp_, _, @N, j_) and the A/W variants are tried. Returns the "
            "matched signature's parameter names and declarations, the name for its return value or the parameter "
            "it returns, and the lookup keys tried."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "names": {"type": "array", "minItems": 1, "maxItems": MAX_LOOKUPS,
                          "items": {"type": "string", "minLength": 1, "maxLength": 256},
                          "description": "Function names as calls name them (CreateFileA, __imp_ReadFile, strcpy)."},
            },
            ["names"],
        ),
        impl=_resolve_signatures,
        data_schema=RESOLVE_DATA_SCHEMA,
    ),
]
