"""Adapter for the call-paths plugin (Call Paths).

Four ``bn_analysis`` tools search a call graph that the caller obtained from Binary Ninja (the core cannot
build one from a file: the graph is Binary Ninja's analysis of functions and the calls inside them), and
one ``raw_bytes`` tool reads an executable's header to say what kind of image it is.

Core API used (all pure stdlib, imported lazily through ``ctx.import_core``):

* ``call_paths.core``: ``CallGraph``, ``search_k_shortest``, ``search_constrained``,
  ``shortest_path_with_count``, ``shortest_path_lengths``, ``shortest_paths_to_targets``,
  ``find_connections``, ``recursive_components``, ``earlier_same_name``, ``NameMatcher``,
  ``CombinedMatcher``, ``PRESETS``, ``PRESET_CATEGORIES`` and the error classes ``CallPathsError``,
  ``LimitError``, ``PatternError``, ``SearchCancelled``.
* ``call_paths.core.image``: ``classify_image`` and ``global_symbols_are_exports``.
* ``call_paths.core.errors``: ``ParseError``.

The searches are the ones the plugin's own commands run (``plugin.py``: "Paths between functions",
"Sinks reachable from here", "Sources to sinks", "Recursive function groups"); the graph is what
``bn_adapter.build_snapshot`` feeds them, here supplied by the caller instead.

Bounds: only the requested page is rendered, and a page (or the list of paths, or the redundant list) that
would not fit in half of the server's response limit is cut short, with ``truncated`` / ``next_offset`` and a
warning, instead of failing the call; an entry that alone does not fit is left out (the list may then be
empty).  Long loops check the deadline every :data:`CHECK_EVERY` iterations.
"""

from __future__ import annotations

import json
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from ..errors import AnalysisError, InputError, LimitExceededError
from .base import (
    BN_ANALYSIS,
    PATH_SCHEMA,
    RAW_BYTES,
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

PLUGIN_ID = "call-paths"
PACKAGE = "call_paths"

#: More than a model can relay in one call, and far below the core's own graph limits (4M nodes, 40M edges).
MAX_EDGES = 100_000
MAX_FUNCTIONS = 100_000
MAX_ALIASES = 8
MAX_NAME_CHARS = 1024  # call_paths.core.matching.MAX_MATCH_NAME_LENGTH: longer names never match a pattern
MAX_K = 100  # the core accepts up to 1000 (algorithms.MAX_K); a model cannot use more than this
MAX_DEPTH = 256  # call_paths.core.algorithms.MAX_DEPTH
MAX_PATH_NODES = MAX_DEPTH + 1
MAX_VIA = 16  # call_paths.core.algorithms.MAX_WAYPOINTS
MAX_AVOID = 1024
MAX_PATTERN_CHARS = 1000  # call_paths.core.matching.MAX_PATTERN_LENGTH
MAX_MATCH_NAMES = 4096
MAX_CATEGORIES = 16
MAX_GROUP_MEMBERS = 256
MAX_REDUNDANT_SHOWN = 100
MAX_SAFE_INTEGER = (1 << 53) - 1
SEARCH_BUDGET = 2_000_000  # call_paths.core.algorithms.DEFAULT_MAX_STEPS (node expansions / neighbour checks)
#: Share of the server's response limit (BN_ORCH_MAX_RESPONSE_BYTES) the listed paths, connections or groups may
#: take; the rest is left for the other fields and the warnings.  A page that would not fit is cut short (and
#: marked truncated, with next_offset) instead of failing the whole call with limit_exceeded.
RESPONSE_SHARE = 0.5
CHECK_EVERY = 1024  # loop iterations between deadline checks

PRESET_KEYS = ("input_apis", "dangerous_sinks")  # call_paths.core.matching.PRESETS
EDGE_SOURCES = ("bn_functions", "bn_callees", "bn_callers", "list_imports")

_IMAGE_FORMATS = {"PE": "pe", "ELF": "elf", "Mach-O": "macho"}

# ---------------------------------------------------------------------------
# schemas
# ---------------------------------------------------------------------------

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
NODE = {
    "type": "object",
    "required": ["address", "name"],
    "properties": {"address": HEX, "name": {"type": ["string", "null"]}},
}
NODE_LIST = {"type": "array", "maxItems": MAX_PATH_NODES, "items": NODE}
PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
}
GRAPH = {
    "type": "object",
    "required": ["nodes", "edges", "named_nodes"],
    "properties": {
        "nodes": {"type": "integer", "minimum": 0},
        "edges": {"type": "integer", "minimum": 0},
        "named_nodes": {"type": "integer", "minimum": 0},
    },
}


def _edges_field() -> Dict[str, Any]:
    return {
        "type": "array",
        "maxItems": MAX_EDGES,
        "description": (
            "The call graph: one {caller, callee} pair per call (duplicates are merged, self-calls kept). From "
            "Binary Ninja: for every function of bn_functions, call bn_callees (depth 1) and add {caller: the "
            "function's start address, callee: each callee's start address}, including callees with provenance "
            "direct, tailcall and import; leave out unresolved-indirect calls, which have no target. Never add "
            "calls that Binary Ninja did not report."
        ),
        "items": object_schema(
            {
                "caller": address_schema("Start address of the calling function."),
                "callee": address_schema("Start address of the called function or import."),
            },
            ["caller", "callee"],
        ),
    }


def _functions_field(required: bool) -> Dict[str, Any]:
    use = (
        "Required: sources and sinks are matched against these names (whole-name match on the name, each "
        "alias and their base names without import decorations such as __imp_ or @GLIBC_2.2.5)."
        if required
        else "Optional: used to label the nodes of the result; a function without edges still becomes a node."
    )
    return {
        "type": "array",
        "maxItems": MAX_FUNCTIONS,
        "description": (
            "{address, name} for the functions of the graph: every row of bn_functions (its start and name), "
            "plus every import of list_imports (its address and name), because sinks and input APIs are usually "
            f"imports. {use}"
        ),
        "items": object_schema(
            {
                "address": address_schema("Function or import start address."),
                "name": {
                    "type": "string",
                    "maxLength": MAX_NAME_CHARS,
                    "description": "The name Binary Ninja shows (an empty string means unnamed).",
                },
                "aliases": {
                    "type": "array",
                    "maxItems": MAX_ALIASES,
                    "items": {"type": "string", "maxLength": MAX_NAME_CHARS},
                    "description": "Optional other names of the same function: the raw (mangled) and full names.",
                },
            },
            ["address", "name"],
        ),
    }


def _analysis_schema(require_functions: bool) -> Dict[str, Any]:
    return object_schema(
        {"edges": _edges_field(), "functions": _functions_field(require_functions)},
        ["edges", "functions"] if require_functions else ["edges"],
        description="Call graph data obtained from Binary Ninja.",
    )


def _avoid_schema() -> Dict[str, Any]:
    return {
        "type": "array",
        "maxItems": MAX_AVOID,
        "items": address_schema("Function start address."),
        "default": [],
        "description": "Functions no reported path may pass through (the endpoints themselves are never avoided).",
    }


def _matcher_schema(role: str, preset: str, categories: str) -> Dict[str, Any]:
    return object_schema(
        {
            "preset": {
                "type": "string",
                "enum": list(PRESET_KEYS),
                "description": (
                    f"A built-in name list of the plugin: input_apis (recv, ReadFile, fgets, getenv...) or "
                    f"dangerous_sinks (strcpy, sprintf, memcpy, system...). Usually {preset}."
                ),
            },
            "categories": {
                "type": "array",
                "maxItems": MAX_CATEGORIES,
                "items": {"type": "string", "maxLength": 64},
                "description": f"Restrict the preset to these category keys. {categories}",
            },
            "pattern": {
                "type": "string",
                "maxLength": MAX_PATTERN_CHARS,
                "description": (
                    "A Python regular expression matched against the whole name (for example 'handle_.*'). "
                    "Patterns with nested repetition or back-references are refused."
                ),
            },
            "names": {
                "type": "array",
                "maxItems": MAX_MATCH_NAMES,
                "items": {"type": "string", "minLength": 1, "maxLength": MAX_NAME_CHARS},
                "description": "Exact names (or base names) to match.",
            },
            "ignore_case": {"type": "boolean", "description": "Match names ignoring case (default false)."},
        },
        [],
        description=(
            f"Which functions are {role}: any function matching the preset, the pattern or one of the names. "
            "Give at least one of them."
        ),
    )


SOURCE_CATEGORIES = "input_apis keys: files, network, environment, ipc, kernel."
SINK_CATEGORIES = (
    "dangerous_sinks keys: string_copy, buffer_format, format_string, unbounded_read, memory_copy, "
    "stack_allocation, command_execution, code_loading."
)


def _max_depth_schema(default: int, description: str) -> Dict[str, Any]:
    return {"type": "integer", "minimum": 1, "maximum": MAX_DEPTH, "default": default, "description": description}


def _offset_schema(description: str) -> Dict[str, Any]:
    # The page echoes the offset; above 2**53-1 it could not be represented in the result.
    return dict(offset_schema(description), maximum=MAX_SAFE_INTEGER)


# ---------------------------------------------------------------------------
# shared helpers
# ---------------------------------------------------------------------------


class _Graph:
    """The supplied call graph as a core ``CallGraph`` plus names and aliases keyed by address.

    ``match_names`` is what the core matchers iterate: every named function plus, with an empty name, every
    function that has only aliases (so a supplied alias is matched even when the display name is empty).
    """

    def __init__(self, graph: Any, names: Dict[int, str], aliases: Dict[int, Tuple[str, ...]]) -> None:
        self.graph = graph
        self.names = names
        self.aliases = aliases
        self.match_names: Dict[int, str] = dict(names)
        for address in aliases:
            self.match_names.setdefault(address, "")

    def node(self, address: int) -> Dict[str, Any]:
        return {"address": hex_address(address), "name": self.names.get(address)}

    def nodes(self, path: Iterable[int]) -> List[Dict[str, Any]]:
        return [self.node(item) for item in path]

    def summary(self) -> Dict[str, Any]:
        return {"nodes": self.graph.node_count, "edges": self.graph.edge_count, "named_nodes": len(self.names)}


def _core_call(ctx: CallContext, core: Any, function: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Run a core function, translating its errors: the supplied data or arguments are the problem."""
    try:
        return function(*args, **kwargs)
    except core.SearchCancelled:
        ctx.check()  # raises the precise error: timeout or cancelled
        raise
    except core.LimitError as exc:
        raise LimitExceededError(f"the supplied call graph exceeds a limit of the call-paths core: {exc}") from None
    except core.CallPathsError as exc:
        raise InputError(f"the call-paths core rejected the input: {exc}") from None


def _build_graph(core: Any, analysis: Mapping[str, Any], ctx: CallContext) -> _Graph:
    names: Dict[int, str] = {}
    aliases: Dict[int, Tuple[str, ...]] = {}
    nodes: Set[int] = set()
    tick = _ticker(ctx)
    for index, item in enumerate(analysis.get("functions", ())):
        tick()
        address = parse_address(item["address"], f"analysis.functions[{index}].address")
        nodes.add(address)
        name = item["name"]
        if name:
            previous = names.get(address)
            if previous is not None and previous != name:
                raise InputError(
                    f"analysis.functions[{index}] names {hex_address(address)} {name!r}, but an earlier entry "
                    f"names it {previous!r}; give each address once"
                )
            names[address] = name
        extra = [alias for alias in item.get("aliases", ()) if alias and alias != name]
        if extra:
            aliases[address] = tuple(dict.fromkeys(aliases.get(address, ()) + tuple(extra)))
    edges = [
        (
            parse_address(edge["caller"], f"analysis.edges[{index}].caller"),
            parse_address(edge["callee"], f"analysis.edges[{index}].callee"),
        )
        for index, edge in enumerate(analysis["edges"])
    ]
    ctx.check()
    graph = _core_call(ctx, core, core.CallGraph, edges, nodes=sorted(nodes))
    if not edges:
        ctx.warn("the supplied call graph has no edges: every result is relative to the supplied data")
    if nodes:
        unlisted = sum(1 for node in graph.nodes() if node not in nodes)
        if unlisted:
            ctx.warn(
                f"{unlisted} call target(s) or caller(s) of the supplied edges are not among the supplied "
                "functions; they appear without a name (add them from bn_functions or list_imports)"
            )
    return _Graph(graph, names, aliases)


def _endpoint(data: _Graph, args: Mapping[str, Any], key: str) -> int:
    node = parse_address(args[key], key)
    if node not in data.graph:
        raise InputError(
            f"the {key} {hex_address(node)} is neither a supplied function nor a node of the supplied call graph"
        )
    return node


def _avoid(data: _Graph, args: Mapping[str, Any], ctx: CallContext, keep: Iterable[int] = ()) -> frozenset:
    avoid = {parse_address(value, f"avoid[{index}]") for index, value in enumerate(args.get("avoid", ()))}
    unknown = sorted(node for node in avoid if node not in data.graph)
    if unknown:
        ctx.warn(f"{len(unknown)} avoided address(es) are not in the supplied graph and have no effect, "
                 f"for example {hex_address(unknown[0])}")
    kept = sorted(avoid & set(keep))
    if kept:
        ctx.warn(f"the endpoint {hex_address(kept[0])} cannot be avoided; it was ignored in avoid")
    return frozenset(avoid - set(keep))


def _matcher(core: Any, spec: Mapping[str, Any], field: str) -> Tuple[Any, str]:
    """A core ``NameMatcher`` / ``CombinedMatcher`` built as the plugin's dialog builds it, and its label."""
    ignore_case = bool(spec.get("ignore_case", False))
    preset = spec.get("preset")
    categories = list(spec.get("categories", ()))
    pattern = spec.get("pattern", "")
    names = list(spec.get("names", ()))
    matchers: List[Any] = []
    labels: List[str] = []
    if categories and not preset:
        raise InputError(f"{field}.categories needs {field}.preset")
    if preset:
        if categories:
            table = {key: entries for key, _, entries in core.PRESET_CATEGORIES[preset]}
            unknown = [key for key in categories if key not in table]
            if unknown:
                raise InputError(
                    f"{field}.categories: {unknown[0]!r} is not a category of {preset}; use one of "
                    + ", ".join(table)
                )
            chosen = tuple(dict.fromkeys(name for key in categories for name in table[key]))
            label = f"preset {preset} ({', '.join(categories)})"
        else:
            chosen = tuple(core.PRESETS[preset])
            label = f"preset {preset}"
        matchers.append(core.NameMatcher.from_names(chosen, ignore_case=ignore_case, description=label))
        labels.append(f"{label}: {len(chosen)} names")
    if pattern:
        try:
            matchers.append(core.NameMatcher.from_pattern(pattern, ignore_case=ignore_case))
        except core.PatternError as exc:
            raise InputError(f"{field}.pattern is refused: {exc}") from None
        labels.append(f"/{pattern}/")
    if names:
        matchers.append(core.NameMatcher.from_names(names, ignore_case=ignore_case, description="names"))
        labels.append(f"{len(names)} listed names")
    if not matchers:
        raise InputError(f"{field} needs a preset, a pattern or names")
    label = " + ".join(labels) + (" (ignoring case)" if ignore_case else "")
    if len(matchers) == 1:
        return matchers[0], label
    return core.CombinedMatcher(matchers, description=label), label


def _match(ctx: CallContext, core: Any, matcher: Any, data: _Graph) -> Set[int]:
    return set(_core_call(ctx, core, matcher.match_all, data.match_names, data.aliases, should_stop=ctx.should_stop))


def _same_name_wrapper(core: Any, data: _Graph, chain: Sequence[int], matched: Set[int]) -> bool:
    """``core.earlier_same_name(chain, matched, ...) is not None``, as the plugin's reports decide it.

    The core copies ``matched`` on every call, which is quadratic over thousands of results; only the
    matched nodes on the chain can make a difference, so only those are passed (the answer is the same).
    """
    on_chain = {node for node in chain[:-1] if node in matched}
    return bool(on_chain) and core.earlier_same_name(chain, on_chain, data.names, data.aliases) is not None


def _ticker(ctx: CallContext) -> Callable[[], None]:
    """A function to call once per loop iteration: it checks the deadline every :data:`CHECK_EVERY` calls."""
    count = [0]

    def tick() -> None:
        count[0] += 1
        if count[0] % CHECK_EVERY == 0:
            ctx.check()

    return tick


def _json_size(value: Any) -> int:
    """An upper bound of the UTF-8 JSON size of ``value`` (ASCII escapes are never shorter than UTF-8)."""
    return len(json.dumps(value, separators=(",", ":"))) + 1


def _response_budget(ctx: CallContext) -> int:
    return int(ctx.config.max_response_bytes * RESPONSE_SHARE)


def _fit(ctx: CallContext, entries: Sequence[Any], render: Callable[[Any], Any], budget: int) -> List[Any]:
    """``render`` of the leading ``entries`` whose JSON fits in ``budget`` bytes.

    The result may be empty: an entry that alone exceeds the budget (or a budget already used up by other
    fields) is left out rather than forced in, because a forced entry would push the whole response over the
    server's limit and fail the call with limit_exceeded.
    """
    out: List[Any] = []
    used = 0
    tick = _ticker(ctx)
    for entry in entries:
        tick()
        item = render(entry)
        size = _json_size(item)
        if used + size > budget:
            break
        out.append(item)
        used += size
    return out


def _render_page(
    ctx: CallContext,
    entries: Sequence[Any],
    args: Mapping[str, Any],
    render: Callable[[Any], Any],
    what: str,
    budget: int,
) -> Dict[str, Any]:
    """One page of ``entries``, rendered only for the page and cut short when it would not fit the response."""
    selected = ctx.page(entries, args["offset"], args["limit"])
    items = _fit(ctx, selected["items"], render, budget)
    if len(items) < selected["returned"]:
        end = selected["offset"] + len(items)
        if items:
            ctx.mark_truncated(
                f"only {len(items)} of the {selected['returned']} requested {what} fit the response size limit; "
                f"continue with offset={end}"
            )
        else:
            ctx.mark_truncated(
                f"the {what} at offset={end} alone does not fit the response size limit, so none is listed; "
                f"raise BN_ORCH_MAX_RESPONSE_BYTES to see it, or skip it with offset={end + 1}"
            )
        selected.update(returned=len(items), truncated=True, next_offset=end)
    selected["items"] = items
    return selected


def _no_names_hint(data: _Graph) -> str:
    if not data.match_names:
        return " (no supplied function has a name)"
    return "; imports must be included in analysis.functions (from list_imports) to match API names"


# ---------------------------------------------------------------------------
# call-paths.find_paths
# ---------------------------------------------------------------------------

FIND_PATHS_DATA = {
    "type": "object",
    "required": ["source", "target", "via", "mode", "paths", "exhaustive", "shortest", "reach", "max_depth", "graph"],
    "properties": {
        "source": NODE,
        "target": NODE,
        "via": {"type": "array", "maxItems": MAX_VIA, "items": NODE},
        "mode": {"enum": ["k_shortest", "constrained", "cycles"]},
        "paths": {
            "type": "array",
            "maxItems": MAX_K,
            "items": {
                "type": "object",
                "required": ["length", "nodes"],
                "properties": {"length": {"type": "integer", "minimum": 0}, "nodes": NODE_LIST},
            },
        },
        "exhaustive": {"type": "boolean"},
        "shortest": {
            "type": ["object", "null"],
            "required": ["length", "count", "count_is_lower_bound"],
            "properties": {
                "length": {"type": "integer", "minimum": 0},
                "count": {"type": "integer", "minimum": 1, "maximum": MAX_SAFE_INTEGER},
                "count_is_lower_bound": {"type": "boolean"},
            },
        },
        "reach": {
            "type": ["object", "null"],
            "required": ["from_source", "to_target"],
            "properties": {
                "from_source": {"type": "integer", "minimum": 0},
                "to_target": {"type": "integer", "minimum": 0},
            },
        },
        "max_depth": {"type": "integer"},
        "graph": GRAPH,
    },
}


def _find_paths(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = ctx.import_core(PLUGIN_ID, PACKAGE)
    data = _build_graph(core, args["analysis"], ctx)
    source = _endpoint(data, args, "source")
    target = _endpoint(data, args, "target")
    via: List[int] = []
    for index, value in enumerate(args.get("via", ())):
        node = parse_address(value, f"via[{index}]")
        if node not in data.graph:
            raise InputError(f"the waypoint {hex_address(node)} is not a node of the supplied call graph")
        via.append(node)
    avoid = _avoid(data, args, ctx, keep=[source, target, *via])
    k, depth = args["k"], args["max_depth"]
    graph = data.graph
    shortest: Optional[Dict[str, Any]] = None
    if via or source == target:
        mode = "constrained" if via else "cycles"
        result = _core_call(
            ctx, core, core.search_constrained, graph, source, target, k, depth,
            via=via, avoid=avoid, shortest_first=True, max_steps=SEARCH_BUDGET, should_stop=ctx.should_stop,
        )
    else:
        mode = "k_shortest"
        result = _core_call(
            ctx, core, core.search_k_shortest, graph, source, target, k, depth,
            avoid=avoid, max_steps=SEARCH_BUDGET, should_stop=ctx.should_stop,
        )
        path, count = _core_call(
            ctx, core, core.shortest_path_with_count, graph, source, target, depth,
            avoid=avoid, should_stop=ctx.should_stop,
        )
        if path is not None:
            shortest = {
                "length": len(path) - 1,
                "count": min(count, MAX_SAFE_INTEGER),
                "count_is_lower_bound": count > MAX_SAFE_INTEGER,
            }
    if result.reason == "k":
        ctx.mark_truncated(f"more than {k} paths exist; raise k to see more")
    elif result.truncated:
        ctx.mark_truncated(
            f"the search stopped at its work budget ({result.reason}) before it was exhaustive; more paths may "
            "exist (lower max_depth or add functions to avoid)"
        )
    reach = None
    if not result.paths:
        forward = _core_call(ctx, core, core.shortest_path_lengths, graph, source, depth, should_stop=ctx.should_stop)
        backward = _core_call(
            ctx, core, core.shortest_path_lengths, graph, target, depth, reverse=True, should_stop=ctx.should_stop
        )
        reach = {"from_source": max(len(forward) - 1, 0), "to_target": max(len(backward) - 1, 0)}
        if not result.truncated:
            what = "cycle through the source" if mode == "cycles" else "path"
            ctx.warn(
                f"no {what} of at most {depth} calls exists in the supplied graph; calls missing from the supplied "
                "data (indirect calls, unresolved targets, callbacks) can hide real paths"
            )
    endpoints = {"source": data.node(source), "target": data.node(target), "via": data.nodes(via)}
    paths = _fit(ctx, result.paths, lambda item: {"length": len(item) - 1, "nodes": data.nodes(item)},
                 _response_budget(ctx) - _json_size(endpoints))
    if not paths and result.paths:
        ctx.mark_truncated(
            f"the shortest of the {len(result.paths)} paths found ({len(result.paths[0]) - 1} calls) alone does "
            "not fit the response size limit, so no path is listed; raise BN_ORCH_MAX_RESPONSE_BYTES or lower "
            "max_depth"
        )
    elif len(paths) < len(result.paths):
        ctx.mark_truncated(
            f"only the {len(paths)} shortest of the {len(result.paths)} paths found fit the response size limit; "
            f"lower k to {len(paths)} or lower max_depth"
        )
    return {
        **endpoints,
        "mode": mode,
        "paths": paths,
        "exhaustive": not result.truncated,
        "shortest": shortest,
        "reach": reach,
        "max_depth": depth,
        "graph": data.summary(),
    }


# ---------------------------------------------------------------------------
# call-paths.find_sinks
# ---------------------------------------------------------------------------

REACHED = {
    "type": "object",
    "required": ["sink", "length", "path"],
    "properties": {"sink": NODE, "length": {"type": "integer", "minimum": 1}, "path": NODE_LIST},
}
MATCH_SUMMARY = {
    "type": "object",
    "required": ["definition", "matched", "avoided", "searched"],
    "properties": {
        "definition": {"type": "string"},
        "matched": {"type": "integer", "minimum": 0},
        "avoided": {"type": "integer", "minimum": 0},
        "searched": {"type": "integer", "minimum": 0},
    },
}
REDUNDANT = {
    "type": "object",
    "required": ["count", "items"],
    "properties": {
        "count": {"type": "integer", "minimum": 0,
                  "description": "Total functions reached only through a same-name wrapper or thunk of a matching "
                  "function (the complete count, even when items lists fewer)."},
        "items": {"type": "array", "maxItems": MAX_REDUNDANT_SHOWN, "items": NODE,
                  "description": f"Those functions as {{address, name}} nodes (cut at {MAX_REDUNDANT_SHOWN}; count "
                  "is the complete total)."},
    },
}

FIND_SINKS_DATA = {
    "type": "object",
    "required": ["source", "sinks", "reachable", "redundant", "max_depth", "stop_at_first", "graph"],
    "properties": {
        "source": NODE,
        "sinks": MATCH_SUMMARY,
        "reachable": dict(PAGE, properties={"items": {"type": "array", "items": REACHED}}),
        "redundant": REDUNDANT,
        "max_depth": {"type": "integer"},
        "stop_at_first": {"type": "boolean"},
        "graph": GRAPH,
    },
}


def _redundant(ctx: CallContext, data: _Graph, nodes: Sequence[int], noun: str) -> Dict[str, Any]:
    ordered = sorted(nodes)
    if ordered:
        ctx.warn(
            f"{len(ordered)} {noun} reached only through a matching function of the same name (a wrapper or thunk "
            "of the same API) are not listed separately (see redundant)"
        )
    # The list may take at most half of the listing budget, so the page beside it always keeps the other half.
    items = _fit(ctx, ordered[:MAX_REDUNDANT_SHOWN], data.node, _response_budget(ctx) // 2)
    if len(items) < len(ordered):
        ctx.mark_truncated(f"redundant lists the first {len(items)} of {len(ordered)} entries")
    return {"count": len(ordered), "items": items}


def _find_sinks(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = ctx.import_core(PLUGIN_ID, PACKAGE)
    matcher, label = _matcher(core, args["sinks"], "sinks")
    data = _build_graph(core, args["analysis"], ctx)
    source = _endpoint(data, args, "source")
    avoid = _avoid(data, args, ctx, keep=[source])
    depth = args["max_depth"]
    sinks = _match(ctx, core, matcher, data)
    sinks.discard(source)
    matched = len(sinks)
    sinks -= avoid
    found = _core_call(
        ctx, core, core.shortest_paths_to_targets, data.graph, source, sinks, depth,
        avoid=avoid, expand_targets=not args["stop_at_first"], should_stop=ctx.should_stop,
    )
    tick = _ticker(ctx)
    kept: List[List[int]] = []
    redundant: List[int] = []
    for sink, path in found.items():
        tick()
        if not _same_name_wrapper(core, data, path, sinks):
            kept.append(path)
        else:
            redundant.append(sink)
    ordered = sorted(kept, key=lambda p: (len(p), p[-1]))
    shown = _redundant(ctx, data, redundant, "sink(s)")
    reachable = _render_page(
        ctx, ordered, args,
        lambda path: {"sink": data.node(path[-1]), "length": len(path) - 1, "path": data.nodes(path)},
        "sinks", _response_budget(ctx) - _json_size(shown),
    )
    if not matched:
        ctx.warn("no supplied function matches the sink definition" + _no_names_hint(data))
    elif not sinks:
        ctx.warn(f"every function matching the sink definition ({matched}) is avoided")
    elif not ordered:
        ctx.warn(
            f"none of the {len(sinks)} matching function(s) is reachable within {depth} calls in the supplied "
            "graph; calls missing from the supplied data (indirect calls, callbacks) can hide real paths"
        )
    return {
        "source": data.node(source),
        "sinks": {"definition": label, "matched": matched, "avoided": matched - len(sinks), "searched": len(sinks)},
        "reachable": reachable,
        "redundant": shown,
        "max_depth": depth,
        "stop_at_first": args["stop_at_first"],
        "graph": data.summary(),
    }


# ---------------------------------------------------------------------------
# call-paths.find_connections
# ---------------------------------------------------------------------------

CONNECTION = {
    "type": "object",
    "required": ["connector", "source", "sink", "cost", "source_path", "sink_path"],
    "properties": {
        "connector": NODE,
        "source": NODE,
        "sink": NODE,
        "cost": {"type": "integer", "minimum": 0},
        "source_path": NODE_LIST,
        "sink_path": NODE_LIST,
    },
}

FIND_CONNECTIONS_DATA = {
    "type": "object",
    "required": ["sources", "sinks", "group_by", "connections", "redundant", "max_depth", "graph"],
    "properties": {
        "sources": MATCH_SUMMARY,
        "sinks": MATCH_SUMMARY,
        "group_by": {"enum": ["sink", "source"]},
        "connections": dict(PAGE, properties={"items": {"type": "array", "items": CONNECTION}}),
        "redundant": REDUNDANT,
        "max_depth": {"type": "integer"},
        "graph": GRAPH,
    },
}


def _find_connections(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = ctx.import_core(PLUGIN_ID, PACKAGE)
    source_matcher, source_label = _matcher(core, args["sources"], "sources")
    sink_matcher, sink_label = _matcher(core, args["sinks"], "sinks")
    data = _build_graph(core, args["analysis"], ctx)
    avoid = _avoid(data, args, ctx)
    depth, group_by = args["max_depth"], args["group_by"]
    sources = _match(ctx, core, source_matcher, data)
    sinks = _match(ctx, core, sink_matcher, data)
    matched_sources, matched_sinks = len(sources), len(sinks - sources)
    sources -= avoid
    sinks = sinks - sources - avoid  # the core treats a function matching both as a source
    found = _core_call(
        ctx, core, core.find_connections, data.graph, sources, sinks, depth,
        group_by=group_by, avoid=avoid, should_stop=ctx.should_stop,
    )
    kept, redundant = [], []
    tick = _ticker(ctx)
    for item in found:
        tick()
        leg, matched = (item.sink_path, sinks) if group_by == "sink" else (item.source_path, sources)
        if not _same_name_wrapper(core, data, leg, matched):
            kept.append(item)
        else:
            redundant.append(item.sink if group_by == "sink" else item.source)

    def render(item: Any) -> Dict[str, Any]:
        return {
            "connector": data.node(item.connector),
            "source": data.node(item.source),
            "sink": data.node(item.sink),
            "cost": item.cost,
            "source_path": data.nodes(item.source_path),
            "sink_path": data.nodes(item.sink_path),
        }

    shown = _redundant(ctx, data, redundant, f"{group_by}(s)")
    connections = _render_page(ctx, kept, args, render, "connections", _response_budget(ctx) - _json_size(shown))
    if not matched_sources:
        ctx.warn("no supplied function matches the source definition" + _no_names_hint(data))
    if not matched_sinks:
        ctx.warn("no supplied function matches the sink definition (functions matching both count as sources)"
                 + _no_names_hint(data))
    if sources and sinks and not kept:
        ctx.warn(
            f"no function reaches both a source and a sink within {depth} calls in total in the supplied graph; "
            "calls missing from the supplied data can hide real connections"
        )
    return {
        "sources": {"definition": source_label, "matched": matched_sources,
                    "avoided": matched_sources - len(sources), "searched": len(sources)},
        "sinks": {"definition": sink_label, "matched": matched_sinks,
                  "avoided": matched_sinks - len(sinks), "searched": len(sinks)},
        "group_by": group_by,
        "connections": connections,
        "redundant": shown,
        "max_depth": depth,
        "graph": data.summary(),
    }


# ---------------------------------------------------------------------------
# call-paths.find_recursive_groups
# ---------------------------------------------------------------------------

GROUP = {
    "type": "object",
    "required": ["size", "kind", "internal_calls", "functions", "functions_truncated"],
    "properties": {
        "size": {"type": "integer", "minimum": 1, "description": "Number of functions in the group."},
        "kind": {"enum": ["direct", "mutual"],
                 "description": "direct for a single self-recursive function, mutual for a group of mutually "
                 "recursive functions (a strongly connected component of size 2 or more)."},
        "internal_calls": {"type": "integer", "minimum": 0,
                           "description": "Calls whose caller and callee are both in the group."},
        "functions": {"type": "array", "maxItems": MAX_GROUP_MEMBERS, "items": NODE,
                      "description": f"The group's member functions as {{address, name}} nodes (cut at "
                      f"{MAX_GROUP_MEMBERS} by address; see functions_truncated)."},
        "functions_truncated": {"type": "boolean",
                                "description": f"True when the group has more than {MAX_GROUP_MEMBERS} members and "
                                "functions lists only the first of them."},
    },
}
FIND_GROUPS_DATA = {
    "type": "object",
    "required": ["groups", "functions_in_groups", "graph"],
    "properties": {
        "groups": dict(PAGE, properties={"items": {"type": "array", "items": GROUP}}),
        "functions_in_groups": {"type": "integer", "minimum": 0},
        "graph": GRAPH,
    },
}


def _find_recursive_groups(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = ctx.import_core(PLUGIN_ID, PACKAGE)
    data = _build_graph(core, args["analysis"], ctx)
    graph = data.graph
    groups = _core_call(ctx, core, core.recursive_components, graph, should_stop=ctx.should_stop)

    def render(group: Sequence[int]) -> Dict[str, Any]:
        members = set(group)
        internal = sum(1 for caller in group for callee in graph.successors(caller) if callee in members)
        return {
            "size": len(group),
            "kind": "direct" if len(group) == 1 else "mutual",
            "internal_calls": internal,
            "functions": data.nodes(group[:MAX_GROUP_MEMBERS]),
            "functions_truncated": len(group) > MAX_GROUP_MEMBERS,
        }

    selected = _render_page(ctx, groups, args, render, "groups", _response_budget(ctx))
    clipped = sum(1 for item in selected["items"] if item["functions_truncated"])
    if clipped:
        ctx.mark_truncated(f"{clipped} group(s) list only their first {MAX_GROUP_MEMBERS} functions (by address)")
    if not groups:
        ctx.warn("no recursion: the supplied call graph has no cycles (indirect calls missing from the supplied "
                 "data can hide recursion)")
    return {
        "groups": selected,
        "functions_in_groups": sum(len(group) for group in groups),
        "graph": data.summary(),
    }


# ---------------------------------------------------------------------------
# call-paths.classify_image (raw_bytes)
# ---------------------------------------------------------------------------

CLASSIFY_DATA = {
    "type": "object",
    "required": ["file", "image", "global_symbols_are_exports"],
    "properties": {
        "file": {
            "type": "object",
            "required": ["name", "size", "sha256", "format", "format_details"],
            "properties": {
                "name": {"type": "string", "description": "Base name of the analysed file."},
                "size": {"type": "integer", "minimum": 0, "description": "Size of the file in bytes."},
                "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$",
                           "description": "SHA-256 of the file contents, lower-case hex."},
                "format": {"enum": ["pe", "elf", "macho", "macho_fat"],
                           "description": "Container format the loader detected."},
                "format_details": {"type": "object",
                                   "description": "Loader-reported header facts; the set of keys depends on "
                                   "file.format (for example machine, bitness and image kind)."},
            },
        },
        "image": {
            "type": "object",
            "required": ["format", "kind", "known", "reason", "description"],
            "properties": {
                "format": {"enum": ["pe", "elf", "macho", None]},
                "kind": {"enum": ["executable", "library", "object", None]},
                "known": {"type": "boolean"},
                "reason": {"type": ["string", "null"]},
                "description": {"type": "string"},
            },
        },
        "global_symbols_are_exports": {"type": "boolean"},
    },
}


def _classify_image(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    binary = ctx.binary
    binary.require_format("pe", "elf", "macho", "macho_fat")  # the core classifies only these headers
    image = ctx.import_core(PLUGIN_ID, PACKAGE, "image")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    content = binary.data

    def read(offset: int, length: int) -> bytes:  # the core bounds-checks offsets and short reads
        return content[offset:offset + length]

    try:
        info = image.classify_image(read)
    except errors.ParseError as exc:
        raise AnalysisError(f"{binary.name} has a {binary.format} header that cannot be read: {exc}") from None
    warnings = []
    if not info.known:
        warnings.append(f"the kind of image could not be decided ({info.reason or 'unrecognised header'})")
    data = {
        "file": {
            "name": binary.name,
            "size": binary.size,
            "sha256": binary.sha256,
            "format": binary.format,
            "format_details": dict(binary.format_details),
        },
        "image": {
            "format": _IMAGE_FORMATS.get(info.format),
            "kind": info.kind or None,
            "known": info.known,
            "reason": info.reason or None,
            "description": info.describe(),
        },
        "global_symbols_are_exports": image.global_symbols_are_exports(info),
    }
    return ToolResult(data, warnings=warnings)


# ---------------------------------------------------------------------------
# the tools
# ---------------------------------------------------------------------------

TOOLS = [
    define_tool(
        name="call-paths.find_paths",
        title="Find shortest call paths",
        description=(
            "Find the k shortest call paths from one function to another in a call graph supplied by the caller "
            "(for example, from an input handler to a dangerous sink). With via, the paths visit those functions "
            "in order; with source equal to target, the paths are the cycles through it. Returns the paths with "
            "named nodes, whether the search was exhaustive, the length and number of shortest paths, and, when "
            "no path exists, how many functions the source reaches and how many reach the target."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=list(EDGE_SOURCES),
        input_schema=object_schema(
            {
                "analysis": _analysis_schema(False),
                "source": address_schema("Start address of the function the paths start at."),
                "target": address_schema("Start address of the function the paths end at."),
                "k": {"type": "integer", "minimum": 1, "maximum": MAX_K, "default": 5,
                      "description": "Number of shortest paths to return (default 5)."},
                "max_depth": _max_depth_schema(32, "Longest path, in calls (default 32)."),
                "via": {
                    "type": "array",
                    "maxItems": MAX_VIA,
                    "items": address_schema("Function start address."),
                    "default": [],
                    "description": "Functions every path must visit, in this order (at most 16; default none).",
                },
                "avoid": _avoid_schema(),
            },
            ["analysis", "source", "target"],
        ),
        impl=_find_paths,
        data_schema=FIND_PATHS_DATA,
    ),
    define_tool(
        name="call-paths.find_sinks",
        title="Find sinks reachable from a function",
        description=(
            "Find which sink functions (by default the plugin's dangerous-sink list: strcpy, sprintf, memcpy, "
            "system...) a function reaches in a call graph supplied by the caller, with one shortest call path "
            "to each, closest first. Sinks reached only through a wrapper of the same API are listed separately."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=list(EDGE_SOURCES),
        input_schema=object_schema(
            {
                "analysis": _analysis_schema(True),
                "source": address_schema("Start address of the function to search from."),
                "sinks": _matcher_schema("sinks", "dangerous_sinks", SINK_CATEGORIES),
                "max_depth": _max_depth_schema(16, "Longest path, in calls (default 16)."),
                "stop_at_first": {
                    "type": "boolean",
                    "default": False,
                    "description": "Stop each path at the first matching sink, so a sink reachable only through "
                    "another sink is not reported (default false).",
                },
                "avoid": _avoid_schema(),
                "offset": _offset_schema("Index of the first reachable sink to return."),
                "limit": limit_schema(50, 1000, "Most reachable sinks to return (default 50)."),
            },
            ["analysis", "source", "sinks"],
        ),
        impl=_find_sinks,
        data_schema=FIND_SINKS_DATA,
    ),
    define_tool(
        name="call-paths.find_connections",
        title="Find source-to-sink connections",
        description=(
            "Find functions that connect input sources (recv, ReadFile, fgets...) to dangerous sinks (strcpy, "
            "memcpy, system...) in a call graph supplied by the caller: a connector reaches a source along one "
            "call chain and a sink along another. Returns, per sink (or per source), the connection with the "
            "fewest calls in both legs, cheapest first."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=list(EDGE_SOURCES),
        input_schema=object_schema(
            {
                "analysis": _analysis_schema(True),
                "sources": _matcher_schema("input sources", "input_apis", SOURCE_CATEGORIES),
                "sinks": _matcher_schema("sinks", "dangerous_sinks", SINK_CATEGORIES),
                "group_by": {
                    "type": "string",
                    "enum": ["sink", "source"],
                    "default": "sink",
                    "description": "One connection per reachable sink (default) or per source that reaches a sink.",
                },
                "max_depth": _max_depth_schema(16, "Most calls in both legs together (default 16)."),
                "avoid": _avoid_schema(),
                "offset": _offset_schema("Index of the first connection to return."),
                "limit": limit_schema(50, 1000, "Most connections to return (default 50)."),
            },
            ["analysis", "sources", "sinks"],
        ),
        impl=_find_connections,
        data_schema=FIND_CONNECTIONS_DATA,
    ),
    define_tool(
        name="call-paths.find_recursive_groups",
        title="Find recursive function groups",
        description=(
            "Find the recursive functions of a call graph supplied by the caller: groups of mutually recursive "
            "functions (strongly connected components) and directly recursive functions, largest group first, "
            "with each group's members and the number of calls inside it."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=list(EDGE_SOURCES),
        input_schema=object_schema(
            {
                "analysis": _analysis_schema(False),
                "offset": _offset_schema("Index of the first group to return."),
                "limit": limit_schema(50, 1000, "Most groups to return (default 50)."),
            },
            ["analysis"],
        ),
        impl=_find_recursive_groups,
        data_schema=FIND_GROUPS_DATA,
    ),
    define_tool(
        name="call-paths.classify_image",
        title="Classify an executable image",
        description=(
            "Read the header of a PE, ELF or Mach-O file and say whether it is an executable, a shared library "
            "(DLL) or an object file, and why; also whether its global function symbols are exports (true for "
            "libraries, object files and PE files, false for ELF and Mach-O executables), as Call Paths decides "
            "which functions are entry points."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema({"path": dict(PATH_SCHEMA)}, ["path"]),
        impl=_classify_image,
        data_schema=CLASSIFY_DATA,
    ),
]
