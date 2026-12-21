"""Adapter for the hashforge plugin (HashForge, offline API-hash resolver).

Six tools over the pure-stdlib core ``hashforge.core``:

* ``hashforge.compute_hash`` (none): hash one export name with the built-in and custom algorithms
  (``algorithms.BUILTIN_ALGORITHMS``, ``Algorithm.hash``, ``config.parse_custom_algorithms``).
* ``hashforge.identify`` (none): find the algorithm, XOR/additive key or rotation behind known
  ``name = hash`` samples (``solver.identify``).
* ``hashforge.resolve_hashes`` (none): look 32-bit values up in the export-name corpus the caller supplies
  (``corpus.merge_exports``, ``corpus.CorpusBuilder``, ``resolver.Resolver``).
* ``hashforge.find_tables`` (raw_bytes): find tables of known API hashes in a file's bytes
  (``scanner.scan_tables_with`` with ``Resolver.resolve_word``, exactly as the plugin scans segments).
* ``hashforge.list_exports`` (raw_bytes): list (and optionally hash) the names a PE image exports
  (``pe_exports.parse_pe_exports``), the input the plugin builds its corpus from.
* ``hashforge.resolve_constants`` (bn_analysis): resolve the integer constants of functions that the
  caller obtained from Binary Ninja (``annotate.resolve_refs``, ``annotate.comment_line``,
  ``annotate.inline_label``), as the plugin's "resolve API hashes" command does with disassembly
  and MLIL constants.

The resolution corpus (``resolve_hashes``, ``find_tables``, ``resolve_constants``) is the export names the
caller supplies (``exports``, for example from ``hashforge.list_exports`` on the DLLs a sample resolves from)
hashed with every selected algorithm.  Since plugin 1.0.1 HashForge bundles no export names: it builds its
corpus only from DLLs the user supplies, so the orchestrator has no corpus of its own either.  A build of the
largest corpus a call accepts (``MAX_EXTRA_NAMES`` names under all 22 built-in algorithms) takes seconds and
short-lived memory, so builds are serialized by ``_BUILD_LOCK`` (held with ``ctx.hold``): concurrent calls
never pile up several builds at once.  Each call builds the corpus of its own arguments.
"""

from __future__ import annotations

import inspect
import json
import re
import threading
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Tuple

from ..errors import AnalysisError, InputError, LimitExceededError, UnsupportedBinaryError
from .base import (
    BN_ANALYSIS,
    NONE,
    PATH_SCHEMA,
    RAW_BYTES,
    SAFE_INTEGER,
    CallContext,
    address_schema,
    define_tool,
    hex_address,
    limit_schema,
    object_schema,
    offset_schema,
    parse_address,
)

PLUGIN_ID = "hashforge"
PACKAGE = "hashforge"

MASK32 = 0xFFFFFFFF
MAX_NAME_CHARS = 1024  # hashforge.core.corpus.MAX_EXPORT_NAME
MAX_MODULE_CHARS = 260  # hashforge.core.corpus.MAX_MODULE_NAME
MAX_SAMPLES = 64  # hashforge.core.config.MAX_PAIRS
MAX_ALGORITHM_NAMES = 64
MAX_CUSTOM = 8  # tools that hash a few names
MAX_CUSTOM_CORPUS = 4  # tools that hash the whole corpus with every custom program
MAX_CUSTOM_ENTRY_CHARS = 48 + 2 + 4096  # name (config.CUSTOM_NAME_RE) + ": " + dsl.MAX_SOURCE_LENGTH
MAX_VALUES = 4096
MAX_EXTRA_MODULES = 64
MAX_EXTRA_NAMES_PER_MODULE = 20_000
MAX_EXTRA_NAMES = 100_000
MAX_CONSTANTS = 20_000
MAX_LINES = 20_000
MAX_LINE_CHARS = 4096
MAX_FUNCTIONS = 20_000
MAX_REFS = 100_000  # constants considered per call, including literals extracted from lines
MAX_MATCHES = 8  # hashforge.core.resolver.Resolver(max_matches=8), the plugin's default
MAX_TABLE_ENTRIES_SHOWN = 64
MAX_TABLES = 10_000  # hashforge.core.scanner.DEFAULT_MAX_HITS
MAX_EXPLANATIONS = 128  # identify: at most 2 per algorithm (xor and add) plus 31 rotations
SCAN_CHECK_EVERY = 0x4000  # words between two deadline checks while scanning
HASH_CHECK_EVERY = 0x100  # hashes between two deadline checks while a corpus is built (a custom hash: <= ~1.5 ms)
PAGE_BUDGET_SHARE = 0.75  # share of the server's response limit one page of items may use

#: A hex literal as Binary Ninja prints integers in disassembly and IL text (not part of an identifier).
_LITERAL = re.compile(r"(?<![0-9A-Za-z_])(-?)0[xX]([0-9a-fA-F]{1,16})(?![0-9A-Za-z_])")
_SIGNED = re.compile(r"^(-?)(?:0[xX]([0-9a-fA-F]{1,16})|([0-9]{1,20}))$")


class _Built(NamedTuple):
    """A finished resolution corpus: the core's immutable ``CorpusLookup`` and what describes it."""

    lookup: Any
    algorithms: Tuple[str, ...]
    hash_errors: Tuple[Tuple[str, int], ...]
    modules: int
    names: int


#: Held while a resolution corpus is built (see the module documentation).
_BUILD_LOCK = threading.Lock()

# ---------------------------------------------------------------------------
# argument schemas
# ---------------------------------------------------------------------------

U32_PATTERN = r"^(0[xX][0-9a-fA-F]{1,8}|[0-9]{1,10})$"


def u32_schema(description: str) -> Dict[str, Any]:
    """An unsigned 32-bit value: an integer, or a decimal or ``0x`` hex string."""
    return {"type": ["integer", "string"], "minimum": 0, "maximum": MASK32, "pattern": U32_PATTERN,
            "description": description}


def constant_schema(description: str) -> Dict[str, Any]:
    """A constant as code holds it: 32-bit unsigned, negative 32-bit, or a 64-bit sign extension (as a string beyond
    2**53-1, such as "0xffffffff8726774c")."""
    return {
        "type": ["integer", "string"],
        "minimum": -0x80000000,
        "maximum": SAFE_INTEGER,
        "pattern": r"^-?(0[xX][0-9a-fA-F]{1,16}|[0-9]{1,20})$",
        "description": description,
    }


NAME_SCHEMA = {"type": "string", "minLength": 1, "maxLength": MAX_NAME_CHARS,
               "description": "Export name exactly as stored in the export table (case-sensitive), e.g. LoadLibraryA."}
ALGORITHMS_SCHEMA = {
    "type": "array",
    "minItems": 1,
    "maxItems": MAX_ALGORITHM_NAMES,
    "items": {"type": "string", "pattern": r"^[a-z0-9_]{1,64}$"},
    "description": "Built-in algorithms to use (default: all 22): ror13, ror13_additive, crc32, djb2, fnv1_32, "
    "fnv1a_32, sdbm, jenkins_oaat, each also with the _upper (ASCII upper-cased) and _wide (UTF-16LE) variant "
    "(ror13_additive has none). Custom algorithms are always used in addition.",
}


def custom_schema(max_items: int) -> Dict[str, Any]:
    return {
        "type": "array",
        "maxItems": max_items,
        "items": {"type": "string", "minLength": 3, "maxLength": MAX_CUSTOM_ENTRY_CHARS},
        "description": "Custom hash programs in HashForge's hash language, one 'name: program' entry each, for "
        "example 'mydjb2: init 5381; h = h * 33 + c;' (h: running hash, c: input byte; operators + - * ^ & | ~, "
        "rol/ror/shl/shr(x, n); 'final h = ...;' runs after the last byte). A name ending in _upper or _wide "
        "hashes the upper-cased or UTF-16LE name.",
    }


def resolution_properties() -> Dict[str, Dict[str, Any]]:
    """Arguments shared by the tools that resolve values against the export-name corpus."""
    return {
        "algorithms": dict(ALGORITHMS_SCHEMA),
        "custom_algorithms": custom_schema(MAX_CUSTOM_CORPUS),
        "xor_key": u32_schema("32-bit XOR key applied to every value before lookup (default 0: none)."),
        "min_value": {"type": "integer", "minimum": 0, "maximum": MASK32,
                      "description": "Values below this are never reported (default: the plugin's 0x10000)."},
        "exports": {
            "type": "array",
            "minItems": 1,
            "maxItems": MAX_EXTRA_MODULES,
            "description": "The export names to resolve against, per module: for example from hashforge.list_exports "
            "on the DLLs the code resolves from, or Binary Ninja's list_exports (at most "
            f"{MAX_EXTRA_NAMES} names in all). HashForge bundles no export names, so this is the whole corpus.",
            "items": object_schema(
                {
                    "module": {"type": "string", "minLength": 1, "maxLength": MAX_MODULE_CHARS,
                               "description": "Module file name, e.g. kernel32.dll."},
                    "names": {"type": "array", "maxItems": MAX_EXTRA_NAMES_PER_MODULE,
                              "items": {"type": "string", "minLength": 1, "maxLength": MAX_NAME_CHARS},
                              "description": "Exported names of the module."},
                },
                ["module", "names"],
            ),
        },
    }


# ---------------------------------------------------------------------------
# data schemas
# ---------------------------------------------------------------------------

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
HASH = {"type": "string", "pattern": "^0x[0-9a-f]{8}$"}
NULLABLE_STRING = {"type": ["string", "null"]}
#: Nullable per-algorithm hash value: a 0x%08x string, or null when the algorithm could not hash the name.
NULLABLE_HASH = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]{8}$"}
#: Container formats the secure loader reports (bn_orchestrator.loader.FORMATS); binary.format is always one.
FORMAT_VALUES = ["pe", "mz", "elf", "macho", "macho_fat", "raw", "empty"]
_PAGE_KEYS = ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"]


def page_schema(item: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "type": "object",
        "required": list(_PAGE_KEYS),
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


MATCH = {
    "type": "object",
    "required": ["algorithm", "label", "module", "export"],
    "properties": {"algorithm": {"type": "string"}, "label": {"type": "string"}, "module": NULLABLE_STRING,
                   "export": {"type": "string"}},
}
MATCHES = {"type": "array", "maxItems": MAX_MATCHES, "items": MATCH}
CORPUS = {
    "type": "object",
    "required": ["modules", "names", "algorithms", "entries", "xor_key", "min_value"],
    "properties": {
        "modules": {"type": "integer", "minimum": 0},
        "names": {"type": "integer", "minimum": 1},
        "algorithms": {"type": "array", "maxItems": MAX_ALGORITHM_NAMES + MAX_CUSTOM_CORPUS,
                       "items": {"type": "string"}},
        "entries": {"type": "integer", "minimum": 0},
        "xor_key": HASH,
        "min_value": HASH,
    },
}

COMPUTE_DATA = {
    "type": "object",
    "required": ["name", "module", "hashes"],
    "properties": {
        "name": {"type": "string"},
        "module": NULLABLE_STRING,
        "hashes": {
            "type": "array",
            "maxItems": MAX_ALGORITHM_NAMES + MAX_CUSTOM,
            "items": {
                "type": "object",
                "required": ["algorithm", "description", "builtin", "value"],
                "properties": {"algorithm": {"type": "string"}, "description": {"type": "string"},
                               "builtin": {"type": "boolean"}, "value": {"type": ["string", "null"],
                                                                         "pattern": "^0x[0-9a-f]{8}$"}},
            },
        },
    },
}

IDENTIFY_DATA = {
    "type": "object",
    "required": ["samples", "tested_algorithms", "skipped_algorithms", "explanations"],
    "properties": {
        "samples": {"type": "array", "maxItems": MAX_SAMPLES, "items": {
            "type": "object", "required": ["name", "hash"],
            "properties": {"name": {"type": "string"}, "hash": HASH}}},
        "tested_algorithms": {"type": "array", "items": {"type": "string"}},
        "skipped_algorithms": {"type": "array", "items": {"type": "string"}},
        "explanations": {"type": "array", "maxItems": MAX_EXPLANATIONS, "items": {
            "type": "object",
            "required": ["algorithm", "method", "key", "rotation", "description"],
            "properties": {"algorithm": {"type": "string"}, "method": {"enum": ["plain", "xor", "add", "ror"]},
                           "key": {"type": ["string", "null"], "pattern": "^0x[0-9a-f]{8}$"},
                           "rotation": {"type": ["integer", "null"], "minimum": 1, "maximum": 31},
                           "description": {"type": "string"}}}},
    },
}

RESOLVE_STATUSES = ["resolved", "unknown", "below_min_value", "ignored_value", "not_32bit"]
RESOLVE_DATA = {
    "type": "object",
    "required": ["corpus", "summary", "results"],
    "properties": {
        "corpus": CORPUS,
        "summary": {"type": "object", "required": ["values", "resolved"] + RESOLVE_STATUSES[1:],
                    "properties": {name: {"type": "integer", "minimum": 0}
                                   for name in ["values"] + RESOLVE_STATUSES}},
        "results": page_schema({
            "type": "object",
            "required": ["input", "value", "status", "matches", "inline_label", "comment"],
            "properties": {"input": {"type": "string"}, "value": {"type": ["string", "null"]},
                           "status": {"enum": RESOLVE_STATUSES}, "matches": MATCHES,
                           "inline_label": NULLABLE_STRING, "comment": NULLABLE_STRING},
        }),
    },
}

TABLES_DATA = {
    "type": "object",
    "required": ["file", "scan", "corpus", "tables"],
    "properties": {
        "file": {
            "type": "object",
            "required": ["name", "size", "format"],
            "properties": {
                "name": {"type": "string", "description": "The scanned file's base name."},
                "size": {"type": "integer", "minimum": 0, "description": "Size of the file in bytes."},
                "format": {"enum": FORMAT_VALUES, "description": "Container format the loader detected."},
            },
        },
        "scan": {
            "type": "object",
            "required": ["word_sizes", "min_run", "big_endian", "unaligned", "max_tables", "entries"],
            "properties": {
                "word_sizes": {"type": "array", "maxItems": 2, "items": {"enum": [4, 8]},
                               "description": "Table word sizes in bytes that were scanned (sorted)."},
                "min_run": {"type": "integer", "minimum": 2,
                            "description": "Fewest consecutive known hashes that were required to form a table."},
                "big_endian": {"type": "boolean", "description": "Whether words were read big-endian."},
                "unaligned": {"type": "boolean",
                              "description": "Whether every byte offset was tried, not only word-aligned ones."},
                "max_tables": {"type": "integer", "minimum": 1, "description": "The table cap the scan used."},
                "entries": {"type": "integer", "minimum": 0,
                            "description": "Total table entries across every table found (full count, before the "
                            "per-table display cap)."},
            },
        },
        "corpus": CORPUS,
        "tables": page_schema({
            "type": "object",
            "required": ["file_offset", "end_offset", "count", "word_size", "algorithms", "entries",
                         "entries_truncated"],
            "properties": {
                "file_offset": {"type": "integer", "minimum": 0},
                "end_offset": {"type": "integer", "minimum": 0},
                "count": {"type": "integer", "minimum": 1},
                "word_size": {"enum": [4, 8]},
                "algorithms": {"type": "array", "items": {"type": "string"}},
                "entries": {"type": "array", "maxItems": MAX_TABLE_ENTRIES_SHOWN, "items": {
                    "type": "object",
                    "required": ["file_offset", "value", "algorithm", "label", "module", "export"],
                    "properties": {
                        "file_offset": {"type": "integer", "minimum": 0,
                                        "description": "File offset of this entry's word."},
                        "value": HASH,
                        "algorithm": {"type": "string",
                                      "description": "Algorithm under which this word resolved to the name."},
                        "label": {"type": "string",
                                  "description": "The full module!export label the hash resolves to."},
                        "module": dict(NULLABLE_STRING, description="Module part of the label, or null when none."),
                        "export": {"type": "string", "description": "Export-name part of the label."},
                    }}},
                "entries_truncated": {"type": "boolean"},
            },
        }),
    },
}

EXPORTS_DATA = {
    "type": "object",
    "required": ["file", "dll_name", "module", "machine", "pe32_plus", "export_count", "skipped", "algorithms",
                 "exports"],
    "properties": {
        "file": {
            "type": "object",
            "required": ["name", "size"],
            "properties": {"name": {"type": "string", "description": "The PE image's base name."},
                           "size": {"type": "integer", "minimum": 0, "description": "Size of the file in bytes."}},
        },
        "dll_name": NULLABLE_STRING,
        "module": NULLABLE_STRING,
        "machine": HEX,
        "pe32_plus": {"type": "boolean"},
        "export_count": {"type": "integer", "minimum": 0},
        "skipped": {"type": "integer", "minimum": 0},
        "algorithms": {"type": "array", "items": {"type": "string"}},
        "exports": page_schema({
            "type": "object", "required": ["name", "hashes"],
            "properties": {
                "name": {"type": "string"},
                "hashes": {"type": ["object", "null"], "additionalProperties": NULLABLE_HASH,
                           "description": "Map of algorithm name to the 8-hex-digit hash of this export name; null "
                           "when no algorithms were requested, and a per-algorithm value is null when that "
                           "algorithm could not hash the name."},
            },
        }),
    },
}

CONSTANTS_DATA = {
    "type": "object",
    "required": ["corpus", "summary", "resolved"],
    "properties": {
        "corpus": CORPUS,
        "summary": {"type": "object",
                    "required": ["constants", "skipped_not_32bit", "distinct_refs", "resolved_refs",
                                 "resolved_values", "functions"],
                    "properties": {name: {"type": "integer", "minimum": 0}
                                   for name in ["constants", "skipped_not_32bit", "distinct_refs", "resolved_refs",
                                                "resolved_values", "functions"]}},
        "resolved": page_schema({
            "type": "object",
            "required": ["address", "value", "function", "source", "operand", "matches", "comment", "inline_label"],
            "properties": {
                "address": HEX,
                "value": HASH,
                "function": {"type": ["object", "null"], "required": ["address", "name"],
                             "properties": {"address": HEX, "name": NULLABLE_STRING}},
                "source": {"enum": ["disassembly", "llil", "mlil", "hlil", "other", "text"],
                           "description": "Where the constant was read: the source the caller tagged it with "
                           "(disassembly/llil/mlil/hlil/other), or 'text' for a literal extracted from a supplied "
                           "disassembly or IL line."},
                "operand": {"type": ["integer", "null"]},
                "matches": {"type": "array", "minItems": 1, "maxItems": MAX_MATCHES, "items": MATCH},
                "comment": {"type": "string"},
                "inline_label": {"type": "string"},
            },
        }),
    },
}

# ---------------------------------------------------------------------------
# helpers (all core access goes through ctx.import_core, at call time)
# ---------------------------------------------------------------------------


def _core(ctx: CallContext, module: str) -> Any:
    return ctx.import_core(PLUGIN_ID, PACKAGE, module)


def _accepts(func: Any, keyword: str) -> bool:
    """True when ``func`` takes the keyword argument ``keyword`` (older cores lack the stop/check callbacks)."""
    try:
        parameters = inspect.signature(func).parameters.values()
    except (TypeError, ValueError):
        return False
    return any(parameter.name == keyword or parameter.kind is inspect.Parameter.VAR_KEYWORD
               for parameter in parameters)


def _hash_text(value: int) -> str:
    return f"0x{value & MASK32:08x}"


def _u32(ctx: CallContext, value: Any, what: str) -> int:
    """A ``u32_schema`` argument as an int (strings are parsed by the core's own ``config.parse_u32``)."""
    if isinstance(value, int):
        return value
    config = _core(ctx, "config")
    errors = _core(ctx, "errors")
    try:
        return config.parse_u32(value, what)
    except errors.ParseError as exc:
        raise InputError(str(exc)) from None


def _signed(value: Any, what: str) -> int:
    """A ``constant_schema`` argument as an int in -2**31 .. 2**64-1."""
    if isinstance(value, int):
        number = value
    else:
        found = _SIGNED.match(value.strip())
        if found is None:
            raise InputError(f"{what} must be an integer or a 0x hex string, not {value[:40]!r}")
        number = int(found.group(2), 16) if found.group(2) else int(found.group(3), 10)
        if found.group(1):
            number = -number
    if not -0x80000000 <= number <= (1 << 64) - 1:
        raise InputError(f"{what} is neither a 32-bit value nor a 64-bit sign extension of one")
    return number


def _algorithms(ctx: CallContext, args: Dict[str, Any], default_all: bool = True) -> List[Any]:
    """The built-in algorithms named in ``algorithms`` plus the compiled ``custom_algorithms``.

    Without ``algorithms`` every built-in algorithm is used (the plugin's default), or none when
    ``default_all`` is false.
    """
    algorithms = _core(ctx, "algorithms")
    config = _core(ctx, "config")
    names = algorithms.algorithm_names()
    if "algorithms" in args:
        enabled, unknown = config.select_algorithms(args["algorithms"], names)
    else:
        enabled, unknown = (list(names) if default_all else []), []
    if unknown:
        raise InputError(f"unknown built-in algorithm(s): {', '.join(unknown)}; known: {', '.join(names)}")
    custom, problems = config.parse_custom_algorithms(args.get("custom_algorithms") or [], reserved=set(names))
    if problems:
        raise InputError("custom algorithm rejected: " + "; ".join(problems))
    return [algorithms.BUILTIN_ALGORITHMS[name] for name in enabled] + list(custom)


def _deadline_checked(ctx: CallContext, algorithms_module: Any, algorithm: Any) -> Any:
    """``algorithm`` with a deadline check every :data:`HASH_CHECK_EVERY` hashes.

    The core's ``build_lookup`` reports progress only after each algorithm has hashed the whole corpus; with
    100 000 supplied names and a slow custom program that is minutes, far past the call's time limit.  The
    check raises the orchestrator's timeout/cancel error, which the core does not catch (it skips only its own
    ``HashForgeError``), so the build stops promptly.
    """
    inner = algorithm.module_func if algorithm.uses_module else algorithm.func
    calls = [0]

    def checked(*parts: Any) -> int:
        calls[0] += 1
        if not calls[0] % HASH_CHECK_EVERY:
            ctx.check()
        return inner(*parts)

    hasher = {"module_func": checked} if algorithm.uses_module else {"func": checked}
    return algorithms_module.Algorithm(name=algorithm.name, description=algorithm.description,
                                       transform=algorithm.transform, builtin=algorithm.builtin, **hasher)


def _json_size(item: Any) -> int:
    """Bytes of ``item`` in the envelope's JSON form (lone surrogates count as the 3 bytes they become)."""
    return len(json.dumps(item, ensure_ascii=False, separators=(",", ":")).encode("utf-8", "surrogatepass"))


def _fit_page(ctx: CallContext, page: Dict[str, Any], noun: str) -> Dict[str, Any]:
    """Shorten a page so its items stay within a share of the server's response limit.

    Without this a page that the schema allows (500 tables of 64 entries, 2000 long export names with their
    hashes) exceeds the response limit and the whole call fails with ``limit_exceeded``.  A shortened page keeps
    its ``limit``, sets ``truncated`` and points ``next_offset`` at the first item left out; it always holds at
    least one item.
    """
    budget = int(ctx.config.limits().max_response_bytes * PAGE_BUDGET_SHARE)
    used = 0
    for count, item in enumerate(page["items"]):
        used += _json_size(item) + 1
        if used > budget and count:
            end = page["offset"] + count
            page.update(items=page["items"][:count], returned=count, truncated=True, next_offset=end)
            ctx.mark_truncated(f"the page was shortened to {count} {noun} to stay within the server's response size "
                               f"limit; call again with offset={end} for the rest")
            break
    return page


def _page(ctx: CallContext, items: Sequence[Any], offset: int, limit: int, noun: str) -> Dict[str, Any]:
    return _fit_page(ctx, ctx.page(items, offset, limit), noun)


def _match(match: Any) -> Dict[str, Any]:
    return {"algorithm": match.algorithm, "label": match.label, "module": match.module or None,
            "export": match.export}


def _extra_exports(ctx: CallContext, args: Dict[str, Any]) -> List[Tuple[str, List[str]]]:
    corpus = _core(ctx, "corpus")
    groups: List[Tuple[str, List[str]]] = []
    total = 0
    for index, item in enumerate(args.get("exports") or []):
        if corpus.normalize_module_name(item["module"]) is None:
            raise InputError(f"$.exports[{index}].module is not a valid module file name (no '!', '/', '\\' or "
                             "control characters)")
        for position, name in enumerate(item["names"]):
            if not corpus.is_valid_export_name(name):
                raise InputError(f"$.exports[{index}].names[{position}] is not a printable export name")
        total += len(item["names"])
        if total > MAX_EXTRA_NAMES:
            raise LimitExceededError(f"exports holds more than {MAX_EXTRA_NAMES} names; split the call",
                                     details={"max_names": MAX_EXTRA_NAMES})
        groups.append((item["module"], list(item["names"])))
    return groups


def _build(ctx: CallContext, selected: List[Any], extra: List[Tuple[str, List[str]]]) -> _Built:
    """Hash the supplied export-name corpus with the ``selected`` algorithms (the expensive part)."""
    algorithms_module = _core(ctx, "algorithms")
    corpus = _core(ctx, "corpus")
    errors = _core(ctx, "errors")
    algorithms = [_deadline_checked(ctx, algorithms_module, algorithm) for algorithm in selected]
    modules = corpus.merge_exports(extra)
    if not modules:
        raise InputError("the export-name corpus is empty: supply export names in exports (HashForge bundles none; "
                         "hashforge.list_exports lists the names of a DLL)")
    ctx.check()
    try:
        builder = corpus.CorpusBuilder(modules, algorithms)
        lookup = builder.build_lookup(lambda done, total: ctx.check())  # the core lets the callback abort the build
    except errors.HashForgeError as exc:  # the core's own caps (labels, entries); unreachable within the schema
        raise AnalysisError(f"the export-name corpus cannot be built: {exc}") from None
    return _Built(lookup=lookup, algorithms=tuple(builder.algorithms),
                  hash_errors=tuple(sorted(builder.hash_errors.items())), modules=len(modules),
                  names=sum(len(names) for _, names in modules))


def _corpus(ctx: CallContext, selected: List[Any], extra: List[Tuple[str, List[str]]]) -> _Built:
    """The resolution corpus of these arguments, built while no other call builds one (see the module docs)."""
    with ctx.hold(_BUILD_LOCK):
        return _build(ctx, selected, extra)


def _resolver(ctx: CallContext, args: Dict[str, Any]) -> Tuple[Any, Dict[str, Any]]:
    """Build the plugin's resolver for these arguments: corpus -> hashed lookup -> :class:`Resolver`."""
    selected = _algorithms(ctx, args)
    resolver_module = _core(ctx, "resolver")
    xor_key = _u32(ctx, args["xor_key"], "XOR key") if "xor_key" in args else 0
    min_value = args.get("min_value", resolver_module.DEFAULT_MIN_VALUE)
    built = _corpus(ctx, selected, _extra_exports(ctx, args))
    for name, count in built.hash_errors:
        ctx.warn(f"{name}: {count} export name(s) could not be hashed (the program's step limit) and are not "
                 "resolvable with it")
    resolver = resolver_module.Resolver(built.lookup, xor_key=xor_key, min_value=min_value, max_matches=MAX_MATCHES)
    summary = {
        "modules": built.modules,
        "names": built.names,
        "algorithms": list(built.algorithms),
        "entries": len(built.lookup),
        "xor_key": _hash_text(xor_key),
        "min_value": _hash_text(min_value),
    }
    return resolver, summary


# ---------------------------------------------------------------------------
# hashforge.compute_hash (none)
# ---------------------------------------------------------------------------


def _compute_hash(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    corpus = _core(ctx, "corpus")
    errors = _core(ctx, "errors")
    name = args["name"]
    if not corpus.is_valid_export_name(name):
        raise InputError("name must be printable text (no control characters)")
    module: Optional[str] = None
    if "module" in args:
        module = corpus.normalize_module_name(args["module"])
        if module is None:
            raise InputError("module is not a valid module file name (no '!', '/', '\\' or control characters)")
    hashes = []
    for algorithm in _algorithms(ctx, args):
        value: Optional[str] = None
        if algorithm.uses_module and module is None:
            ctx.warn(f"{algorithm.name} also hashes the module name; pass module (for example kernel32.dll)")
        else:
            try:
                value = _hash_text(algorithm.hash(name, module or ""))
            except errors.HashForgeError as exc:
                ctx.warn(f"{algorithm.name} cannot hash this name: {exc}")
        hashes.append({"algorithm": algorithm.name, "description": algorithm.description,
                       "builtin": algorithm.builtin, "value": value})
    return {"name": name, "module": module, "hashes": hashes}


# ---------------------------------------------------------------------------
# hashforge.identify (none)
# ---------------------------------------------------------------------------


def _identify(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    corpus = _core(ctx, "corpus")
    solver = _core(ctx, "solver")
    pairs: List[Tuple[str, int]] = []
    for index, sample in enumerate(args["samples"]):
        if not corpus.is_valid_export_name(sample["name"]):
            raise InputError(f"$.samples[{index}].name must be printable text (no control characters)")
        pairs.append((sample["name"], _u32(ctx, sample["hash"], f"hash of sample {index}")))
    errors = _core(ctx, "errors")
    algorithms = _algorithms(ctx, args)
    module_dependent = [algorithm.name for algorithm in algorithms if algorithm.uses_module]
    if module_dependent:
        ctx.warn(f"{', '.join(module_dependent)} also hash the module name, which the samples do not carry; "
                 "not tested")
    # solver.identify silently passes over an algorithm that cannot hash every sample name (a custom program's
    # step limit); find those here so tested_algorithms only names what was really compared.
    unhashable: List[str] = []
    for algorithm in algorithms:
        if algorithm.uses_module:
            continue
        try:
            for name, _ in pairs:
                algorithm.hash(name)
        except errors.HashForgeError as exc:
            unhashable.append(algorithm.name)
            ctx.warn(f"{algorithm.name} cannot hash every sample name ({exc}); not tested")
    tested = [algorithm.name for algorithm in algorithms
              if not algorithm.uses_module and algorithm.name not in unhashable]
    skipped = [algorithm.name for algorithm in algorithms
               if algorithm.uses_module or algorithm.name in unhashable]
    results = solver.identify(pairs, algorithms)
    if len(pairs) < 2:
        ctx.warn("with a single sample XOR and additive keys cannot be tested (one sample fits every key); "
                 "supply at least two samples")
    if not results:
        ctx.warn("no tested algorithm explains all samples; the hash may use another algorithm, a different "
                 "name normalisation, or a seed: try custom_algorithms")
    explanations = [
        {
            "algorithm": result.algorithm,
            "method": result.method,
            "key": _hash_text(result.key) if result.method in ("xor", "add") else None,
            "rotation": result.key if result.method == "ror" else None,
            "description": result.describe(),
        }
        for result in results
    ]
    return {
        "samples": [{"name": name, "hash": _hash_text(value)} for name, value in pairs],
        "tested_algorithms": tested,
        "skipped_algorithms": skipped,
        "explanations": explanations,
    }


# ---------------------------------------------------------------------------
# hashforge.resolve_hashes (none)
# ---------------------------------------------------------------------------


def _resolve_hashes(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    values = [_signed(value, f"$.values[{index}]") for index, value in enumerate(args["values"])]
    resolver, corpus_summary = _resolver(ctx, args)
    resolver_module = _core(ctx, "resolver")
    annotate = _core(ctx, "annotate")
    results = []
    counts = {name: 0 for name in RESOLVE_STATUSES}
    for raw, given in zip(values, args["values"]):
        observed = resolver_module.normalize_constant(raw)
        matches: Tuple[Any, ...] = ()
        if observed is None:
            status = "not_32bit"
        elif observed < resolver.min_value:
            status = "below_min_value"
        elif observed in resolver_module.IGNORED_VALUES:
            status = "ignored_value"
        else:
            matches = resolver.resolve(raw)
            status = "resolved" if matches else "unknown"
        counts[status] += 1
        results.append({
            "input": str(given),
            "value": None if observed is None else _hash_text(observed),
            "status": status,
            "matches": [_match(match) for match in matches],
            "inline_label": annotate.inline_label(matches) if matches else None,
            "comment": annotate.comment_line(observed, matches, resolver.xor_key) if matches else None,
        })
    if counts["unknown"]:
        ctx.warn("values reported as unknown are not in the supplied corpus under the selected algorithms and XOR "
                 "key; try hashforge.identify with known samples, or supply more export names")
    return {
        "corpus": corpus_summary,
        "summary": {"values": len(values), **counts},
        "results": _page(ctx, results, args["offset"], args["limit"], "results"),
    }


# ---------------------------------------------------------------------------
# hashforge.find_tables (raw_bytes)
# ---------------------------------------------------------------------------


class _ScanStopped(Exception):
    """Raised from the resolve callback to abandon a scan at the deadline."""


def _find_tables(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    binary = ctx.binary
    if binary.format == "empty":
        raise UnsupportedBinaryError(f"{binary.name} is empty; there are no bytes to scan for hash tables")
    scanner = _core(ctx, "scanner")
    corpus = _core(ctx, "corpus")
    resolver, corpus_summary = _resolver(ctx, args)
    word_sizes = sorted(set(args["word_sizes"]))
    max_tables = args["max_tables"]
    calls = [0]

    def resolve(word: int) -> Optional[Tuple[str, str]]:
        calls[0] += 1
        if not calls[0] % SCAN_CHECK_EVERY and ctx.should_stop():
            raise _ScanStopped()
        return resolver.resolve_word(word)

    hits: List[Any] = []
    capped = False
    entries_capped = False
    # Plugin 1.0.1 stops one scan after this many table entries (a run longer than its MAX_TABLE_ENTRIES is
    # reported as consecutive tables); older cores have no such cap.
    entry_cap: Optional[int] = getattr(scanner, "DEFAULT_MAX_ENTRIES", None)
    # The resolve wrapper alone cannot stop a scan: the core resolves only words that fit in 32 bits, so a uint64
    # scan of bytes whose upper halves are nonzero never calls it.  Cores that poll a stop callback get one.
    stop = {"should_stop": ctx.should_stop} if _accepts(scanner.scan_tables_with, "should_stop") else {}
    for word_size in word_sizes:
        ctx.check()
        remaining = max_tables - len(hits)
        # One table more than still fits is asked for, so the cap is reported only when a table was really left
        # out (exactly max_tables tables is a complete result).
        try:
            caps = {} if entry_cap is None else {"max_entries": entry_cap}
            found = scanner.scan_tables_with(binary.data, word_size, resolve, min_run=args["min_run"],
                                             big_endian=args["big_endian"], step=1 if args["unaligned"] else None,
                                             max_hits=remaining + 1, **caps, **stop)
        except _ScanStopped:
            ctx.check()
            raise
        ctx.check()  # a scan stopped by should_stop returns the tables found so far: never report them as complete
        if len(found) > remaining:
            capped = True
            found = found[:remaining]
        if entry_cap is not None and sum(hit.count for hit in found) >= entry_cap:
            entries_capped = True  # the core stops a scan once it has reported this many table entries
        hits.extend(found)
        if capped:
            break
    if capped:
        ctx.mark_truncated(f"the scan stopped at max_tables={max_tables} tables; more tables may follow")
    if entries_capped:
        ctx.mark_truncated(f"a scan stopped after {entry_cap} table entries (the plugin's cap per scan); more tables "
                           "may follow")
    hits.sort(key=lambda hit: (hit.offset, hit.word_size))
    tables = []
    for hit in hits:
        shown = hit.entries[:MAX_TABLE_ENTRIES_SHOWN]
        tables.append({
            "file_offset": hit.offset,
            "end_offset": hit.end,
            "count": hit.count,
            "word_size": hit.word_size,
            "algorithms": list(hit.algorithms),
            "entries": [
                {"file_offset": entry.offset, "value": _hash_text(entry.value), "algorithm": entry.algorithm,
                 "label": entry.name, "module": corpus.split_label(entry.name)[0] or None,
                 "export": corpus.split_label(entry.name)[1]}
                for entry in shown
            ],
            "entries_truncated": hit.count > len(shown),
        })
    if any(table["entries_truncated"] for table in tables):
        ctx.mark_truncated(f"tables with more than {MAX_TABLE_ENTRIES_SHOWN} entries list only their first "
                           f"{MAX_TABLE_ENTRIES_SHOWN} entries (count gives the full size)")
    if not hits:
        ctx.warn("no table of at least min_run consecutive known hashes was found in the file bytes; hashes "
                 "stored in code (immediates), encrypted or computed at run time are not seen by this scan")
    return {
        "file": {"name": binary.name, "size": binary.size, "format": binary.format},
        "scan": {"word_sizes": word_sizes, "min_run": args["min_run"], "big_endian": args["big_endian"],
                 "unaligned": args["unaligned"], "max_tables": max_tables,
                 "entries": sum(hit.count for hit in hits)},
        "corpus": corpus_summary,
        "tables": _page(ctx, tables, args["offset"], args["limit"], "tables"),
    }


# ---------------------------------------------------------------------------
# hashforge.list_exports (raw_bytes)
# ---------------------------------------------------------------------------


def _list_exports(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    binary = ctx.binary
    binary.require_format("pe")
    pe_exports = _core(ctx, "pe_exports")
    corpus = _core(ctx, "corpus")
    errors = _core(ctx, "errors")
    check = {"check": ctx.check} if _accepts(pe_exports.parse_pe_exports, "check") else {}
    try:
        exports = pe_exports.parse_pe_exports(binary.data, **check)
    except errors.ParseError as exc:
        raise AnalysisError(f"{binary.name} is a PE image but its export directory cannot be read: {exc}") from None
    algorithms = _algorithms(ctx, args, default_all=False)
    module = corpus.normalize_module_name(exports.dll_name) or corpus.normalize_module_name(binary.name)
    names = list(exports.names)
    # Only the requested page is hashed: hashing is per name and pages are bounded.
    page = ctx.page(names, args["offset"], args["limit"])
    failed: Dict[str, int] = {}
    items = []
    for name in page["items"]:
        hashes: Optional[Dict[str, Optional[str]]] = None
        if algorithms:
            ctx.check()  # a page of long names under every algorithm is seconds of hashing
            hashes = {}
            for algorithm in algorithms:
                try:
                    hashes[algorithm.name] = _hash_text(algorithm.hash(name, module or ""))
                except errors.HashForgeError:
                    hashes[algorithm.name] = None
                    failed[algorithm.name] = failed.get(algorithm.name, 0) + 1
        items.append({"name": name, "hashes": hashes})
    page["items"] = items
    _fit_page(ctx, page, "exports")
    for name, count in sorted(failed.items()):
        ctx.warn(f"{name} could not hash {count} name(s) of this page (the program's step limit)")
    if not names:
        ctx.warn(f"{binary.name} exports no names (an export directory may still hold ordinal-only exports)")
    if exports.skipped:
        ctx.warn(f"{exports.skipped} export name(s) were unreadable or not printable ASCII and were skipped")
    return {
        "file": {"name": binary.name, "size": binary.size},
        "dll_name": exports.dll_name or None,
        "module": module,
        "machine": hex_address(exports.machine),
        "pe32_plus": exports.pe32_plus,
        "export_count": len(names),
        "skipped": exports.skipped,
        "algorithms": [algorithm.name for algorithm in algorithms],
        "exports": page,
    }


# ---------------------------------------------------------------------------
# hashforge.resolve_constants (bn_analysis)
# ---------------------------------------------------------------------------

CONSTANTS_ANALYSIS = object_schema(
    {
        "constants": {
            "type": "array",
            "maxItems": MAX_CONSTANTS,
            "description": "Integer constants of the functions to examine, one {address, value} per operand. From "
            "Binary Ninja: the integer operands of each instruction (fetch_disassembly) or the MLIL constants "
            "(get_il with view=mlil; bn_il_search with operation=CONST); value as shown, negative and 64-bit "
            "sign-extended forms are accepted.",
            "items": object_schema(
                {
                    "address": address_schema("Address of the instruction that holds the constant."),
                    "value": constant_schema("The constant (integer or 0x hex string)."),
                    "function": address_schema("Start address of the containing function (optional)."),
                    "operand": {"type": "integer", "minimum": 0, "maximum": 64,
                                "description": "Operand index of the constant (optional)."},
                    "source": {"enum": ["disassembly", "llil", "mlil", "hlil", "other"],
                               "description": "Where the constant was read (default disassembly)."},
                },
                ["address", "value"],
            ),
        },
        "lines": {
            "type": "array",
            "maxItems": MAX_LINES,
            "description": "Disassembly or IL text lines {address, text, function}: the lines of fetch_disassembly, "
            "get_il (hlil, mlil or llil) or decompile_function, each with the address Binary Ninja prints for "
            "it. Every 0x hex literal in the text is taken as a constant of that address.",
            "items": object_schema(
                {
                    "address": address_schema("Address of the line's instruction."),
                    "text": {"type": "string", "maxLength": MAX_LINE_CHARS, "description": "The line text."},
                    "function": address_schema("Start address of the containing function (optional)."),
                },
                ["address", "text"],
            ),
        },
        "functions": {
            "type": "array",
            "maxItems": MAX_FUNCTIONS,
            "description": "Optional {address, name} pairs from bn_functions, used to name the functions of the "
            "resolved constants.",
            "items": object_schema(
                {
                    "address": address_schema("Function start address."),
                    "name": {"type": "string", "maxLength": 1024, "description": "Function name."},
                },
                ["address", "name"],
            ),
        },
    },
    [],
    description="Constants (or the text lines holding them) obtained from Binary Ninja; give constants, lines "
    "or both.",
)


def _resolve_constants(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    analysis = args["analysis"]
    constants = analysis.get("constants") or []
    lines = analysis.get("lines") or []
    if not constants and not lines:
        raise InputError("analysis holds no constants and no lines: supply the constants of the functions to "
                         "examine (analysis.constants) or their disassembly/IL text (analysis.lines)")
    annotate = _core(ctx, "annotate")
    resolver_module = _core(ctx, "resolver")
    names = {parse_address(item["address"], f"$.analysis.functions[{index}].address"): item["name"]
             for index, item in enumerate(analysis.get("functions") or [])}

    def function_of(item: Dict[str, Any], where: str) -> Optional[int]:
        return parse_address(item["function"], f"{where}.function") if "function" in item else None

    raw_refs: List[Tuple[int, int, Optional[int], Optional[int], str]] = []
    skipped = 0
    for index, item in enumerate(constants):
        where = f"$.analysis.constants[{index}]"
        raw_refs.append((parse_address(item["address"], f"{where}.address"), _signed(item["value"], f"{where}.value"),
                         function_of(item, where), item.get("operand"), item.get("source", "disassembly")))
    for index, line in enumerate(lines):
        if not index % 1000:
            ctx.check()
        where = f"$.analysis.lines[{index}]"
        address = parse_address(line["address"], f"{where}.address")
        function = function_of(line, where)
        for found in _LITERAL.finditer(line["text"]):
            number = int(found.group(2), 16)
            if found.group(1):
                number = -number
            if not -0x80000000 <= number:
                skipped += 1  # a negative value wider than 32 bits
                continue
            raw_refs.append((address, number, function, None, "text"))
            if len(raw_refs) > MAX_REFS:  # constants alone are bounded far below by the schema
                raise LimitExceededError(f"analysis yields more than {MAX_REFS} constants; split the call by function",
                                         details={"max_constants": MAX_REFS})
    early_skipped = skipped
    refs = []
    for address, raw, function, operand, source in raw_refs:
        value = resolver_module.normalize_constant(raw)
        if value is None:
            skipped += 1  # wider than 32 bits: an address or a 64-bit value, never a 32-bit API hash
            continue
        refs.append(annotate.ConstantRef(address, value, function, names.get(function, "") if function is not None
                                         else "", operand, source))
    resolver, corpus_summary = _resolver(ctx, args)
    ctx.check()
    resolved = annotate.resolve_refs(refs, resolver)
    items = []
    for item in resolved:
        ref = item.ref
        function = None
        if ref.function_start is not None:
            function = {"address": hex_address(ref.function_start), "name": ref.function_name or None}
        items.append({
            "address": hex_address(ref.address),
            "value": _hash_text(ref.value),
            "function": function,
            "source": ref.source,
            "operand": ref.operand,
            "matches": [_match(match) for match in item.matches],
            "comment": annotate.comment_line(ref.value, item.matches, resolver.xor_key),
            "inline_label": annotate.inline_label(item.matches),
        })
    if not resolved:
        ctx.warn("no constant in the supplied data is a known API hash under the selected algorithms and XOR key; "
                 "constants missing from the supplied data or built at run time are not seen")
    distinct = len({(ref.address, ref.value) for ref in refs})
    return {
        "corpus": corpus_summary,
        "summary": {
            "constants": len(raw_refs) + early_skipped,
            "skipped_not_32bit": skipped,
            "distinct_refs": distinct,
            "resolved_refs": len(resolved),
            "resolved_values": len({item.ref.value for item in resolved}),
            "functions": len({ref.function_start for ref in refs if ref.function_start is not None}),
        },
        "resolved": _page(ctx, items, args["offset"], args["limit"], "resolved constants"),
    }


# ---------------------------------------------------------------------------
# the tools
# ---------------------------------------------------------------------------


def _with_resolution(properties: Dict[str, Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    merged = dict(properties)
    merged.update(resolution_properties())
    return merged


TOOLS = [
    define_tool(
        name="hashforge.compute_hash",
        title="Hash one export name with every HashForge algorithm",
        description=(
            "Compute the 32-bit hash of one export name with HashForge's built-in algorithms (ROR-13, the "
            "Metasploit block_api ror13_additive, CRC-32, djb2, FNV-1/1a, sdbm, Jenkins one-at-a-time, each also "
            "upper-cased and UTF-16LE) and optional custom programs. Returns one 0x%08x value per algorithm."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "name": dict(NAME_SCHEMA),
                "module": {"type": "string", "minLength": 1, "maxLength": MAX_MODULE_CHARS,
                           "description": "Module file name (e.g. kernel32.dll), needed by ror13_additive."},
                "algorithms": dict(ALGORITHMS_SCHEMA),
                "custom_algorithms": custom_schema(MAX_CUSTOM),
            },
            ["name"],
        ),
        impl=_compute_hash,
        data_schema=COMPUTE_DATA,
    ),
    define_tool(
        name="hashforge.identify",
        title="Identify an API-hash algorithm",
        description=(
            "Find which hash algorithm explains known export-name/hash samples (taken from a sample's hash table or "
            "code): a plain algorithm, an algorithm combined with a 32-bit XOR or additive key, or a generic "
            "h = ror(h, n) + c hash with its rotation. Returns every explanation that fits all samples."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "samples": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": MAX_SAMPLES,
                    "description": "Known pairs: the export name and the hash the sample uses for it (two or more "
                    "are needed to find a key).",
                    "items": object_schema(
                        {"name": dict(NAME_SCHEMA), "hash": u32_schema("The observed 32-bit hash.")},
                        ["name", "hash"],
                    ),
                },
                "algorithms": dict(ALGORITHMS_SCHEMA),
                "custom_algorithms": custom_schema(MAX_CUSTOM),
            },
            ["samples"],
        ),
        impl=_identify,
        data_schema=IDENTIFY_DATA,
    ),
    define_tool(
        name="hashforge.resolve_hashes",
        title="Resolve API hashes to names",
        description=(
            "Resolve 32-bit hash values to module!export names offline, by hashing the export names you supply "
            "(exports; HashForge bundles none, hashforge.list_exports lists a DLL's names) with the selected "
            "algorithms, optionally under an XOR key. Returns, per value, its status (resolved, unknown, "
            "below_min_value, ignored_value, not_32bit), every match, and the comment and inline label the plugin "
            "would write."
        ),
        requirement=NONE,
        input_schema=object_schema(
            _with_resolution({
                "values": {"type": "array", "minItems": 1, "maxItems": MAX_VALUES,
                           "items": constant_schema("A hash value as seen in code or data."),
                           "description": "Values to resolve (32-bit, negative 32-bit or 64-bit sign-extended)."},
                "offset": offset_schema("Index of the first result to return."),
                "limit": limit_schema(100, 1000, "Most results to return."),
            }),
            ["values", "exports"],
        ),
        impl=_resolve_hashes,
        data_schema=RESOLVE_DATA,
    ),
    define_tool(
        name="hashforge.find_tables",
        title="Find tables of API hashes in a file",
        description=(
            "Scan the bytes of any file (PE, ELF, shellcode, memory dump) for tables of known API hashes: runs of "
            "at least min_run consecutive 32-bit words (or 64-bit slots with a zero upper half) that resolve in "
            "the export names you supply (exports; HashForge bundles none). Returns each table's file offset, "
            "size, algorithms and entries."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            _with_resolution({
                "path": dict(PATH_SCHEMA),
                "word_sizes": {"type": "array", "minItems": 1, "maxItems": 2, "uniqueItems": True,
                               "items": {"enum": [4, 8]}, "default": [4, 8],
                               "description": "Table word sizes in bytes to scan for (default [4, 8])."},
                "min_run": {"type": "integer", "minimum": 2, "maximum": 1000, "default": 3,
                            "description": "Fewest consecutive distinct known hashes that form a table (default 3)."},
                "big_endian": {"type": "boolean", "default": False,
                               "description": "Read words big-endian (default little-endian)."},
                "unaligned": {"type": "boolean", "default": False,
                              "description": "Also try every byte offset, not only word-aligned ones (slower)."},
                "max_tables": {"type": "integer", "minimum": 1, "maximum": MAX_TABLES, "default": 1000,
                               "description": "Stop after this many tables (default 1000)."},
                "offset": offset_schema("Index of the first table to return."),
                "limit": limit_schema(50, 500, "Most tables to return."),
            }),
            ["path", "exports"],
        ),
        impl=_find_tables,
        data_schema=TABLES_DATA,
    ),
    define_tool(
        name="hashforge.list_exports",
        title="List a PE image's export names, optionally with their hashes",
        description=(
            "List the names a PE image (DLL or EXE) exports, read from its export directory, optionally with their "
            "hashes under chosen algorithms (module-dependent ones use the image's DLL name). Pass the names as "
            "exports to hashforge.resolve_hashes, find_tables and resolve_constants: they are the corpus those "
            "tools resolve against."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "algorithms": dict(ALGORITHMS_SCHEMA, description="Algorithms to hash every listed name with "
                                   "(default: no hashes). Built-in names as in hashforge.compute_hash."),
                "custom_algorithms": custom_schema(MAX_CUSTOM_CORPUS),
                "offset": offset_schema("Index of the first export to return."),
                "limit": limit_schema(200, 2000, "Most exports to return."),
            },
            ["path"],
        ),
        impl=_list_exports,
        data_schema=EXPORTS_DATA,
    ),
    define_tool(
        name="hashforge.resolve_constants",
        title="Resolve hashed constants in functions",
        description=(
            "Resolve the integer constants of functions, supplied from Binary Ninja's disassembly or IL, to the "
            "API names they hash among the export names you supply (exports; HashForge bundles none), as "
            "HashForge's 'resolve API hashes' command does inside Binary Ninja. Returns "
            "each resolved constant with its address, function, matches, and the comment and inline label the "
            "plugin would write."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["fetch_disassembly", "get_il", "bn_il_search", "decompile_function", "bn_decompile",
                    "bn_functions"],
        input_schema=object_schema(
            _with_resolution({
                "analysis": CONSTANTS_ANALYSIS,
                "offset": offset_schema("Index of the first resolved constant to return."),
                "limit": limit_schema(100, 1000, "Most resolved constants to return."),
            }),
            ["analysis", "exports"],
        ),
        impl=_resolve_constants,
        data_schema=CONSTANTS_DATA,
    ),
]
