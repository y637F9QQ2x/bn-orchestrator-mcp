# Adapter contract

Normative specification for authors of `bn_orchestrator/adapters/<module>.py`, contract version 1.

An *adapter* exposes the analysis core of one plugin of the suite as MCP tools. It is a thin, honest
translation layer: it validates arguments, obtains its input (a file through the secure loader, or
Binary Ninja data supplied by the caller), calls the plugin's pure-stdlib core, and converts the result
into documented, bounded JSON. "MUST", "MUST NOT", "SHOULD" and "MAY" are used as in RFC 2119. Rules
marked *(enforced)* are checked automatically -- at registration (the server refuses to start) or by
the test suite -- so a violation cannot ship silently.

Contents

1. [Checklist](#1-checklist)
2. [Where an adapter sits](#2-where-an-adapter-sits)
3. [Files you add](#3-files-you-add)
4. [Tool names](#4-tool-names)
5. [ToolSpec](#5-toolspec)
6. [The requirement model](#6-the-requirement-model)
7. [Implementing a tool](#7-implementing-a-tool)
8. [Importing the plugin core](#8-importing-the-plugin-core)
9. [The envelope](#9-the-envelope)
10. [Output rules: JSON-safe, bounded, paginated](#10-output-rules-json-safe-bounded-paginated)
11. [Errors](#11-errors)
12. [Time, cancellation and determinism](#12-time-cancellation-and-determinism)
13. [Security rules](#13-security-rules)
14. [Manifest fragment](#14-manifest-fragment)
15. [Tests, coverage and CI](#15-tests-coverage-and-ci)
16. [Worked example A: a raw_bytes tool (pe-triage)](#16-worked-example-a-a-raw_bytes-tool-pe-triage)
17. [Worked example B: a bn_analysis tool (call-paths)](#17-worked-example-b-a-bn_analysis-tool-call-paths)
18. [The 83 plugins](#18-the-83-plugins)

---

## 1. Checklist

An adapter is done when every box holds:

- [ ] One module `bn_orchestrator/adapters/<plugin_module>.py` (plugin id with `-` replaced by `_`)
      exposing `TOOLS: list[ToolSpec]`, built with `define_tool` (section 7), with the module constants
      `PLUGIN_ID` and `PACKAGE` (section 8).
- [ ] Tool names `<plugin-id>.<verb>` with a verb from the vocabulary, at most 63 and ideally at most 40
      characters (section 4); one requirement per tool chosen by section 6.
- [ ] The plugin core is imported lazily with `ctx.import_core(PLUGIN_ID, PACKAGE, ...)`, never at module
      import time (section 8).
- [ ] Inputs: `raw_bytes` tools read only `ctx.binary` / `ctx.load(...)` (at most 4 files per call);
      `bn_analysis` tools read only their closed, documented `analysis` object and never derive analysis
      from bytes; raw bytes in arguments use `hex_bytes_schema` (section 6).
- [ ] Output: `data` is a JSON object described by a `data_schema`; curated fields in the forms of
      section 10 (hex addresses, integer sizes, `null` for absent values); every list is paginated with
      `ctx.page` or capped by a documented `maxItems`.
- [ ] Expected failures raise the `OrchestratorError` subclass chosen by the "who can fix it" rule, with
      an actionable message (section 11); core cancellation is mapped with `ctx.check()` (section 12).
- [ ] No file writes, no subprocess, no network, no `eval`/`exec`, no core function that takes a path
      (section 13).
- [ ] `bn_orchestrator/manifest/<plugin-id>.json` lists exactly the tools (section 14).
- [ ] `tests/adapters/test_<plugin_module>.py`; the adapter module has at least 90 % line+branch
      coverage on its own; the whole suite passes on the CI matrix (section 15).

## 2. Where an adapter sits

```
MCP client --stdio--> transport.py --> server.py --> Registry.dispatch(name, arguments)
                                                         |
                                     ToolSpec.handler(arguments) -> envelope     (built by define_tool)
                                                         |
                       validate args -> load `path` (raw_bytes) -> impl(args, ctx) -> finalize envelope
                                                         |
                                     ctx.import_core("<plugin-id>", "<pkg>", "<module>")
                                                         |
                                     <suite>/<plugin-id>/<pkg>/core/   (pure stdlib, untouched)
```

Adapters never touch the transport, the server, `sys.path`, `binaryninja`, or the plugin's
`bn_adapter.py` / `plugin.py` (those import Binary Ninja). Everything an adapter needs is in
`bn_orchestrator.adapters.base`, `bn_orchestrator.errors` and the plugin core.

## 3. Files you add

For a plugin with id `<plugin-id>` and package `<pkg>` (see `bn_orchestrator.plugins.KNOWN_PLUGINS`):

| file | content |
|------|---------|
| `bn_orchestrator/adapters/<plugin_module>.py` | the adapter; `<plugin_module>` is the **plugin id** with `-` replaced by `_` (`il-rewrite-rules` -> `il_rewrite_rules.py`, not the package name `il_rewrite`) *(enforced: a module may only define tools of the plugin it is named after)* |
| `bn_orchestrator/manifest/<plugin-id>.json` | the manifest fragment (section 14) *(enforced: must match the adapter exactly)* |
| `tests/adapters/test_<plugin_module>.py` | the adapter's tests (section 15) |

The registry discovers adapter modules automatically, and the server lists their tools. For a plugin
already in `KNOWN_PLUGINS`, also add its README catalog rows and update the section-18 table and the
README counts (`tests/test_readme.py` checks them). A plugin new to the suite also needs a `KNOWN_PLUGINS`
entry, an `<plugin-id>@<tag>` entry in the README clone loop, and every plugin count (83) and tool count
updated. Modules named `base` or starting with `_` are not adapters (use `_<name>.py` for private helpers
shared by adapters, if ever needed). The one exception is `_orchestrator.py`: it holds the orchestration
meta-tools (`orchestrator.list_capabilities`, `orchestrator.analyze`, `orchestrator.run_pipeline`), which
the registry imports with the built-in tools; it may define only `orchestrator.*` tools *(enforced)*.
`orchestrator.analyze` runs a fixed battery of `raw_bytes` tools (`_orchestrator.BATTERY`) that need
nothing but `path`; renaming one of those tools or making another argument required breaks the battery
*(enforced by `tests/test_meta_tools.py`)*.

## 4. Tool names

- Form: `<plugin-id>.<verb>`, for example `pe-triage.scan`, `deep-search.find_bytes`,
  `call-paths.find_paths`. *(enforced)*
- `<plugin-id>` is the plugin's id from `KNOWN_PLUGINS`; `<verb>` is lower-case snake_case
  (`[a-z][a-z0-9]*(_[a-z0-9]+)*`, so never a double underscore). Full regex:
  `^[a-z][a-z0-9]*(?:-[a-z0-9]+)*\.[a-z][a-z0-9]*(?:_[a-z0-9]+)*$`. *(enforced)*
- At most 63 characters, so that the underscore alias (one character longer) fits the 64-character
  tool-name limit of common LLM APIs. *(enforced)* Aim for at most 40: clients prefix MCP tool names
  (for example `mcp__<server>__<tool>`), and every character of yours is one they cannot use.
- `<verb>` is an imperative verb, optionally followed by its object. Use the vocabulary below, so that
  tools of the same kind have the same verb across all 83 plugins; coin a new verb only when none fits.
  Names are API: renaming one is a breaking change.

| verb | use it for |
|------|------------|
| `scan` | sweep a whole file (or a whole supplied data set) and report everything found |
| `find_<things>` | search for items that match criteria (`find_paths`, `find_bytes`, `find_guids`) |
| `list_<things>` | enumerate the items of one kind without judging them (`list_exports`, `list_members`) |
| `parse_<thing>`, `decode_<thing>` | turn one encoded structure or value into fields (`parse_pdata`, `decode_ioctl`) |
| `classify_<things>` | label supplied items (`classify_xrefs`, `classify_strings`) |
| `identify`, `identify_<thing>` | say what something is (`identify` a hash algorithm, `identify_packer`) |
| `resolve_<things>` | map identifiers to names or meanings (`resolve_ordinals`, `resolve_syscalls`) |
| `compute_<thing>` | compute a value from the arguments (`compute_hash`, `compute_entropy`) |
| `demangle`, `diff`, `lint`, `verify_<thing>` | what the words say |

- `orchestrator.*` is reserved for the built-in tools (`bn_orchestrator/builtin.py`) and the orchestration
  meta-tools (`bn_orchestrator/adapters/_orchestrator.py`). *(enforced)*
- Every name is unique across the whole catalogue, underscore aliases included: a collision stops the
  server at start-up with a `RegistrationError` naming the tool. *(enforced)*
- The underscore alias `<plugin-id>__<verb>` is derived automatically for clients that reject dots
  (`BN_ORCH_TOOL_NAME_STYLE=underscore`); both forms are accepted in calls. Do not define aliases
  yourself.

## 5. ToolSpec

`bn_orchestrator.adapters.base.ToolSpec` is a frozen dataclass; construction validates every field and
raises `RegistrationError` on any violation *(enforced)*.

| field | type | rules |
|-------|------|-------|
| `name` | `str` | section 4 |
| `title` | `str` | one line, 1-80 characters, sentence case, starting with an imperative verb ("Triage a PE file", "Find shortest call paths"). Unique across the whole catalogue *(enforced by `tests/test_registry.py`)*: a model picks tools by title, so when two plugins offer the same kind of tool, each title says what sets its tool apart ("List PE exports with the ntdll prototypes they resolve to", "List PE exports with the ordinal base and directory problems") |
| `description` | `str` | 1-4000 characters (aim for under 600): an imperative sentence saying what the tool computes, then what it returns, in plain sentences. Do not restate the requirement; the server appends the requirement contract (and, for `bn_analysis`, the `bn_sources`) to every description automatically |
| `requirement` | `str` | `"raw_bytes"`, `"bn_analysis"` or `"none"` (section 6) |
| `input_schema` | JSON Schema object | see below |
| `handler` | `(arguments: dict) -> envelope dict` | MUST NOT raise. Build it with `define_tool` (section 7) rather than by hand |
| `data_schema` | JSON Schema object | MUST be given for adapter tools, with `"type": "object"` *(enforced by `tests/test_manifest.py`)*: `data` is always a JSON object, so fields can be added later without breaking callers. Its `required` lists every top-level key of `data`. Enforced by the registry on every successful call (a violation becomes `internal_error`) |
| `bn_sources` | tuple of str | `bn_analysis` only, 1-16 entries, each `[A-Za-z0-9_.:/-]{1,128}`: the Binary Ninja MCP tools the caller can obtain the `analysis` data from (for example `bn_functions`, `bn_callees`, `get_il`). Empty for other requirements |
| `timeout_s` | number or `None` | optional, `(0, 3600]`; can only shorten the server-wide limit (`BN_ORCH_TOOL_TIMEOUT_S`) |

`input_schema` rules *(all enforced)*:

- A JSON Schema (draft 2020-12 dialect, no `$schema` key) of exactly this top-level form:
  `{"type": "object", "properties": {...}, "required": [...], "additionalProperties": false}`
  (plus an optional `description`/`title`). No top-level `anyOf`/`oneOf`/`allOf` -- several clients
  reject them. Build it with `object_schema(properties, required)`.
- Every argument name is snake_case and every argument schema has a non-empty `description`.
- Self-contained: no `$ref`, `$defs`, `definitions`, `$id`, `$anchor`, `$dynamicRef`. (The same holds
  for `data_schema`.)
- `integer` means a JSON integer: `1.0` is rejected (a stricter reading than plain JSON Schema).
- Integers in arguments are limited to +-(2^53-1) (`base.SAFE_INTEGER`), the range every JSON parser holds
  exactly: clients whose JSON library reads numbers as doubles (JavaScript's) round larger ones before they
  arrive, so the server refuses any larger integer in the arguments *(enforced by `check_argument_bounds`)*
  and no schema may bound an integer beyond that range *(enforced at registration)*. An argument that can
  hold a larger value -- an address, a 64-bit constant -- also accepts a decimal or `0x` hex string
  (`address_schema` does; a signed one adds an optional `-` to the pattern).
- Top-level `default` values are filled in before your implementation runs (deep copies); nested
  defaults are not -- read nested optional values with `.get(...)`.
- Bound everything the caller controls: `maxItems` on arrays, `maxLength` on strings, `minimum`/`maximum`
  on numbers. The schema is the first line of defence against oversized work.
- The schema itself must validate in linear time: jsonschema runs every `pattern` with Python's regex
  engine, which holds the GIL for the whole call. Patterns are anchored (`^...$`) and repeat no group
  without a bound (`^[0-9a-f]*$`, not `^([0-9a-f]{2})*$`) *(enforced for the shipped tools by
  `tests/test_registry.py`)*; `uniqueItems` only on arrays of at most 256 items (jsonschema compares a list
  it cannot sort, such as integers mixed with strings, pair by pair) *(enforced)* -- merge duplicates in code.
- Reuse the fragments in `base`: `PATH_SCHEMA`, `address_schema(description)`, `offset_schema()`,
  `limit_schema(default, maximum)`, `hex_bytes_schema(description, max_bytes)`, `object_schema(...)`.

Argument names follow one vocabulary, so that a model that learned one tool can call the next:

| argument | meaning and schema |
|----------|--------------------|
| `path`, `<role>_path` | files read through the loader (section 6.1); `dict(PATH_SCHEMA)` |
| `analysis` | Binary Ninja data (section 6.2) |
| `address`, `addresses` | one or several virtual addresses; `address_schema(...)` |
| `function` | the start address of a function; `address_schema(...)` |
| `start`, `end` | an address range, `end` exclusive; `address_schema(...)` |
| `file_offset` | a position in the file; an integer with `minimum: 0` |
| `offset`, `limit` | paging only (`offset_schema()`, `limit_schema(...)`); never a file position |
| `<role>_hex` | raw bytes, two hex digits per byte (`data_hex`, `key_hex`); `hex_bytes_schema(...)` |
| `now` | the reference time in Unix seconds (section 12) |
| `min_<x>`, `max_<x>` | numeric bounds of a search (`min_length`, `max_depth`, `max_results`) |

## 6. The requirement model

Each tool declares the strongest thing it needs. The tag is shown to the orchestrating model in the tool
description, in `_meta["bn-orchestrator/requirement"]`, in `orchestrator.catalog` and in every envelope.

### 6.1 `raw_bytes`: the tool reads a file itself

- MUST declare a required string argument `path` (use `dict(PATH_SCHEMA)`) and MUST NOT declare
  `analysis`. *(enforced)*
- The contract loads `path` through the secure loader before your implementation runs; use
  `ctx.binary` (a `LoadedBinary`: `.data` (bytes), `.name`, `.size`, `.format`, `.format_details`,
  `.sha256`, `.require_format(...)`). Provenance (`meta.inputs`) and `meta.bytes_read` are recorded
  automatically.
- A tool that needs a second file (a signature file, a coverage trace, an original next to a patched
  copy) declares another string argument named `<role>_path` (for example `signature_path`) and loads
  it with `ctx.load(args["signature_path"])`. At most 4 files per call (`MAX_FILES_PER_CALL`), so one
  call can never pin more than 4 times `BN_ORCH_MAX_FILE_BYTES` *(enforced)*. Never open, stat or list
  files yourself.
- Never pass a caller-supplied path to a plugin core; pass bytes. Cores that read their own bundled data
  (through their own `__file__`) are fine.
- Check the format early: `ctx.binary.require_format("pe")` raises `unsupported_binary` for anything
  else. Formats (from the header sniff): `pe` (MZ with a PE signature), `mz` (DOS executable without
  one), `elf`, `macho`, `macho_fat`, `raw`, `empty`.
- Files that Binary Ninja (or a plugin running inside it) exported -- a call-paths snapshot, a symbol
  export -- are Binary Ninja analysis, not raw bytes. The framework has no input for them yet: do not
  route them through `path` or `<role>_path`. Offer the inline `analysis` form (section 6.2) and say in
  the manifest `note` that an export-file input is wanted.

### 6.2 `bn_analysis`: the caller supplies Binary Ninja data

The orchestrator has no Binary Ninja. Tools whose cores consume intermediate language, cross-references,
call graphs, types, decompiler output or Binary Ninja's string/function lists get that data from the
caller -- typically an LLM that also drives a Binary Ninja MCP server.

- MUST declare a required argument `analysis`: a closed object schema built with `object_schema(...)`
  (`additionalProperties: false`) that declares at least one field, every field snake_case and with a
  description; and 1-16 `bn_sources`. *(enforced)* A caller can therefore never smuggle undeclared data
  in, and the schema alone tells a model exactly what to fetch.
- Each field description names the `bn_sources` tool the data comes from and how that tool's output maps
  onto the field (worked example B: "for every function of bn_functions, call bn_callees and add
  {caller, callee}"). Bound every array and string (`maxItems`, `maxLength`).
- Size the bounds for what a model can relay: `analysis` travels through the orchestrating model's
  context and output, so think hundreds to a few thousand items per call, never millions. The hard
  ceiling is `BN_ORCH_MAX_MESSAGE_BYTES` (64 MiB by default). Whole-program data that a model cannot
  relay needs an export-file input, which the framework does not offer yet (section 6.1).
- MUST NOT derive analysis from bytes. Never lift, disassemble, guess functions or synthesize IL, xrefs or
  call graphs from a file to "fill in" missing data. If the data is insufficient, fail with
  `invalid_input` or answer honestly with what the data supports.
- MAY additionally take an optional `path` when the core also needs raw bytes the caller cannot easily
  ship (for example reading bytes at supplied addresses); the tool is still `bn_analysis`.
- Results are relative to the supplied data. Say so where it matters: warn when the data looks
  incomplete (unknown endpoints, edges to unknown functions, empty inputs), and phrase negative results
  as "not found in the supplied data". `meta.analysis_source = "caller_supplied"` is set automatically.
- Validate semantically after the schema: unknown references, duplicates that matter, inconsistent
  sizes. Report problems as `invalid_input` with the JSON path of the offending item when possible.

Use these shapes for common inputs so that the orchestrating model can reuse data across tools:

| data | shape |
|------|-------|
| function | `{"address": <addr>, "name": <str>}` |
| call edge | `{"caller": <addr>, "callee": <addr>}` |
| string | `{"address": <addr>, "value": <str>, "encoding": <str, optional>}` |
| text line (disassembly, IL, pseudo-C) | `{"address": <addr>, "text": <str>, "function": <addr, optional>}` |
| cross-reference | `{"from": <addr>, "to": <addr>, "function": <addr, optional>}` |
| raw bytes | `<role>_hex`: `hex_bytes_schema(...)` on input (read with `parse_hex_bytes`), `bytes_preview(...)` on output |

`<addr>` is `address_schema(...)` on input (a decimal or `0x` hex string in 0..2^64-1, or an integer up to
2^53-1; convert with `parse_address(value, "name")`) and a `hex_address(...)` string on output.

Name `bn_sources` after the tools of the Binary Ninja MCP server used with this suite, exactly as it
lists them (a different server's tool names are allowed; then say so in the field descriptions):

| data | `bn_sources` |
|------|--------------|
| functions (address, name) | `bn_functions`, `function_at`, `search_functions_by_name` |
| call graph | `bn_callees`, `bn_callers`, `bn_call_paths` |
| cross-references | `bn_xrefs`, `bn_refs_from`, `get_xrefs_to` |
| intermediate language, SSA | `get_il`, `bn_il_search`, `bn_ssa_def`, `bn_ssa_uses`, `bn_var_refs` |
| pseudo-C / disassembly text | `decompile_function`, `bn_decompile`, `fetch_disassembly` |
| control flow | `bn_cfg`, `bn_dominators` |
| strings | `bn_strings`, `list_strings`, `list_all_strings`, `bn_derived_strings` |
| types and structures | `get_type_info`, `list_local_types`, `get_user_defined_type`, `bn_vtables` |
| imports, exports, sections | `list_imports`, `list_exports`, `list_sections`, `list_segments` |
| bytes at an address | `bn_bytes_at`, `hexdump_address` |

### 6.3 `none`: everything is in the arguments

For tools that need neither a file nor Binary Ninja data: demangle a name, compute or identify a hash,
decode an IOCTL code, verify a rewrite rule, lint a supplied manifest text. They MUST NOT declare `path`
or `analysis`. *(enforced)* Raw bytes in the arguments (a buffer to decode or hash) are always a
`<role>_hex` argument built with `hex_bytes_schema(description, max_bytes)` and read with
`parse_hex_bytes(args["data_hex"], "data_hex")` -- never base64, never arrays of integers.

### 6.4 Choosing

1. Does the core need Binary Ninja analysis results (IL, xrefs, functions, types, HLIL text, call
   graph) that cannot be computed from the file by the core itself? -> `bn_analysis`.
2. Otherwise, does it read a file? -> `raw_bytes`.
3. Otherwise -> `none`.

A plugin may offer tools with different requirements (deep-search scans file bytes, `raw_bytes`, and
searches IL text lines, `bn_analysis`). Section 18 lists what each plugin offers.

## 7. Implementing a tool

Use `define_tool`; it builds a handler that honours the whole contract:

```python
from .base import RAW_BYTES, CallContext, PATH_SCHEMA, ToolResult, define_tool, object_schema

def _scan(args: dict, ctx: CallContext) -> ToolResult:   # or return plain data
    ...

TOOLS = [define_tool(name="<plugin-id>.<verb>", title=..., description=..., requirement=RAW_BYTES,
                     input_schema=object_schema({"path": dict(PATH_SCHEMA)}, ["path"]),
                     impl=_scan, data_schema=DATA_SCHEMA)]
```

The handler validates the arguments against `input_schema` (filling top-level defaults), loads `path`
when declared, checks the deadline, runs `impl(args, ctx)`, and converts the return value -- or any
exception -- into a finalized envelope. It never raises.

`impl` returns either plain data or `ToolResult(data, warnings=[...], meta={...})`. `ToolResult.meta`
adds tool-specific `meta` keys; it MUST NOT use the orchestrator-owned keys `bytes_read`, `truncated`,
`truncations`, `elapsed_ms`, `inputs`, `analysis_source` *(enforced)*.

`CallContext` (the `ctx` argument):

| member | meaning |
|--------|---------|
| `ctx.binary` | the `LoadedBinary` of the `path` argument (raises `internal_error` for tools without one) |
| `ctx.load(path)` | read another file through the secure loader (counted in `meta`; at most 4 files per call, including `path`) |
| `ctx.import_core(plugin_id, pkg, module="")` | import the plugin core or `core.<module>` (section 8) |
| `ctx.should_stop()` | true once the call is cancelled or past its deadline; pass it to cores as their stop callback |
| `ctx.check()` | raise `timeout` or `cancelled` if the call must stop; call it in long adapter loops |
| `ctx.hold(lock)` | context manager: hold a `threading` lock, waiting at most until the deadline (then `timeout`) or until the call is cancelled (then `cancelled`) |
| `ctx.remaining_s()`, `ctx.deadline`, `ctx.timeout_s` | the time budget (monotonic clock) |
| `ctx.warn(message)` | add a warning (deduplicated) |
| `ctx.mark_truncated(reason=None)` | declare `data` incomplete (`meta.truncated`); `reason` becomes a warning |
| `ctx.page(items, offset, limit)` | a self-describing page of a list (section 10); marks the data truncated when the page is partial |
| `ctx.config` | the server configuration (limits); read-only |

Calls run concurrently, each in its own worker thread (up to `BN_ORCH_MAX_CONCURRENCY`). Keep adapters
stateless: no module-level mutable state, no caches shared between calls. The one exception is the
immutable result of an expensive, pure precomputation over the plugin's bundled data, which every call
would otherwise repeat: keep at most one, build it while holding a module-level lock with `ctx.hold(...)`
(which also keeps concurrent calls from building several copies at once), replace it as a whole (a single
reference assignment, so readers need no lock), and key it by the core module object it came from. No
shipped adapter needs one today: the hashforge adapter kept its bundled corpus lookup this way until
hashforge 1.0.1 dropped the bundled corpus; it now builds each call's corpus from the supplied export
names and only serializes the builds with a module-level lock held with `ctx.hold(...)`, so that
concurrent calls never hold several builds' memory at once. If a core keeps mutable
module-level state (a cache, a registry it fills lazily), serialize the calls that touch it with a
module-level `threading.Lock` in the adapter, held with `ctx.hold(...)` -- never a bare `with lock:`.
A call abandoned at the hard time limit keeps running and may keep the lock; `ctx.hold` waits no longer
than the call may run and then fails with `timeout`:

```python
_CORE_LOCK = threading.Lock()

def _impl(args, ctx):
    with ctx.hold(_CORE_LOCK):
        ...
```

Hand-written handlers are allowed only with a strong reason. They MUST return an envelope for their own
`name` and `requirement`, MUST NOT raise, and MUST load files only through
`bn_orchestrator.adapters.base.current_context().load(...)`. The registry contains violations
(`internal_error`), but do not rely on that.

## 8. Importing the plugin core

```python
PLUGIN_ID = "pe-triage"
PACKAGE = "pe_triage"

report = ctx.import_core(PLUGIN_ID, PACKAGE, "report")   # <suite>/pe-triage/pe_triage/core/report.py
core = ctx.import_core("call-paths", "call_paths")       # <suite>/call-paths/call_paths/core/__init__.py
```

`ctx.import_core` is `bn_orchestrator.plugins.import_core` (the process-wide `PluginManager`). Define
the module constants `PLUGIN_ID` and `PACKAGE` once and use them in every call.

- Import inside the implementation, at call time. NEVER import a plugin core at module level: a missing
  plugin must still list its tools, and its calls must answer `plugin_unavailable` with the reason
  *(enforced by `tests/test_registry.py::test_adapters_are_discovered_without_importing_any_plugin_core`,
  which discovers every adapter in a fresh interpreter in which importing a core fails and checks that
  every tool of every manifest fragment is listed)*.
- Plugins are independent: imports are serialized per plugin, so a core that is slow to import delays
  only its own plugin's calls.
- Pass the plugin id and the package from `KNOWN_PLUGINS`. Three packages are not the id with
  underscores: `anti-analysis-seeker` -> `anti_analysis`, `com-guid-resolver` -> `com_guid`,
  `il-rewrite-rules` -> `il_rewrite`. A wrong pairing, an unknown id or an invalid module name is a
  `RegistrationError` (a defect, reported as `internal_error`).
- What you get: the real module objects of the core, imported under a private namespace
  (`_bn_orchestrator_plugins_<n>.<pkg>.core...`) without touching `sys.path`, without running
  `<pkg>/__init__.py` (its `__version__` is provided statically for cores that import it), and with
  `binaryninja` blocked. Results are cached per process.
- If the core or the module fails to import, every call raises `PluginUnavailableError`, which the
  contract turns into a `plugin_unavailable` envelope. Do not catch it.
- Only import `core` and its sub-modules. Never import `<pkg>.bn_adapter`, `<pkg>.plugin` or the
  plugin's top-level `__init__.py`.

## 9. The envelope

Every call returns:

```json
{
  "ok": true,
  "tool": "<canonical tool name>",
  "requirement": "raw_bytes | bn_analysis | none",
  "data": "<any JSON value; null when ok is false>",
  "warnings": ["<sentence>"],
  "error": null,
  "meta": {"bytes_read": 0, "truncated": false}
}
```

| field | meaning |
|-------|---------|
| `ok` | true on success; false means `data` is null and `error` is set |
| `tool`, `requirement` | the canonical name and the requirement of the tool |
| `data` | the result, matching the tool's `data_schema` |
| `warnings` | sentences about caveats: incomplete input, heuristics, cuts (at most 100, deduplicated) |
| `error` | `{"code", "message", "details"?}` (section 11) |
| `meta.bytes_read` | bytes read through the loader during the call |
| `meta.truncated` | true when `data` is incomplete for any reason (a page, a core limit, a server cut) |
| `meta.truncations` | where the server cut lists or strings to its limits (path, kind, kept, total) |
| `meta.inputs` | provenance of every loaded file: path, name, size, format, SHA-256 |
| `meta.analysis_source` | `"caller_supplied"` for `bn_analysis` tools |
| `meta.elapsed_ms` | duration of the call (omitted with `BN_ORCH_TIMING=0`); the only run-dependent field |

The server sends the envelope as `structuredContent` and as JSON text, with `isError = not ok`; every
tool's `outputSchema` is the envelope schema with your `data_schema` embedded.

## 10. Output rules: JSON-safe, bounded, paginated

**Curate.** Map core results to documented JSON objects field by field, as the worked examples do. Do
not dump internal dataclasses or serializer output wholesale: core field names change, and models read
what they are given. Keep what an analyst needs; leave out internal bookkeeping.

**JSON-safe** *(enforced; violations become `internal_error`)*:

- Plain values only: `dict` (string keys), `list`, `str`, `int`, `float`, `bool`, `None`. Tuples become
  lists, enums their values, integer keys strings; anything else -- bytes, sets, dataclasses, objects --
  is refused. Convert explicitly.
- Integers within +-(2^53-1). Finite floats only.

**One form per kind of value**, across all adapters:

| value | form |
|-------|------|
| virtual address, RVA | `hex_address(value)` -> `"0x401000"` (lower case, no padding) |
| size, count, index, file offset | integer (files are at most 2 GiB, so these always fit) |
| other 64-bit value (a hash, a flags word, a GUID part) | hex string |
| absent or unknown value | `null` -- never `""`, `0` or `-1` |
| enumeration (severity, category, kind) | lower-case snake_case string: `"medium"`, `"compiler"` |
| time | integer Unix seconds, plus a display string when the plugin has one |
| bytes | `bytes_preview(data)` -> `{"hex": <first 64 bytes>, "size": n, "truncated": bool}`; never bulk content |
| object keys | snake_case |

**Deterministic.** The same input gives the same output: sort sets and dictionaries built from sets,
keep core order where it is meaningful, and never put the current time in `data` unless the caller can
pin it (section 12).

**Bounded.** Every list in `data` is either paginated with `ctx.page`, or capped by a constant of the
core or the file format that the `data_schema` states as `maxItems` (worked example A pages the
anomalies and caps `sections` at the core's 2048). A tool has one `offset`/`limit` pair and so pages
one list -- the one that grows with the input; if two lists grow with it, cap one or split the tool.
Paginate like this:

```python
"offset": offset_schema("Index of the first match to return."),
"limit": limit_schema(100, 1000, "Most matches to return."),
...
"matches": ctx.page(matches, args["offset"], args["limit"]),
```

`ctx.page` returns `{"items", "total", "offset", "limit", "returned", "truncated", "next_offset"}` and
marks the envelope truncated when the page is partial. Keep default page sizes small (tens to a few
hundred items). When a core stops early (a result cap, a step budget), call
`ctx.mark_truncated("<what was cut and why>")`. Never drop items silently.

The server's own limits (`max_list_items`, `max_string_chars`, `max_response_bytes`) are a safety net,
not a design tool: a response cut by them, or replaced by `limit_exceeded`, means the adapter should have
paginated.

## 11. Errors

Never raise out of a handler; `define_tool` guarantees it. Inside `impl`, raise the
`bn_orchestrator.errors` class that tells the caller what to do; unexpected exceptions become
`internal_error` (with a traceback in the server log) -- do not catch them generically.

| code | class | raise when |
|------|-------|-----------|
| `invalid_input` | `InputError` | an argument is wrong in a way the schema cannot express (unknown endpoint, inconsistent values) |
| `invalid_path` | `InvalidPathError` | (raised by the loader) |
| `file_not_found` | `MissingFileError` | (raised by the loader) |
| `access_denied` | `AccessDeniedError` | (raised by the loader) |
| `unsupported_binary` | `UnsupportedBinaryError` | the file is readable but not a format or architecture the tool handles |
| `plugin_unavailable` | `PluginUnavailableError` | (raised by `import_core`) |
| `analysis_failed` | `AnalysisError` | the file is in a format the tool handles, but malformed or truncated so the core cannot analyse it |
| `limit_exceeded` | `LimitExceededError` | the input exceeds a hard cap of the core that the schema cannot bound |
| `timeout` / `cancelled` | `DeadlineExceededError` / `CallCancelledError` | use `ctx.check()`, which picks the right one |
| `internal_error` | `InternalError` | a defect (rarely raised explicitly) |

When the input is bad, pick the code by asking **who can fix it**:

1. The caller, by changing the arguments -- including supplied `analysis` data, text, `<role>_hex`
   bytes or a mangled name that the core rejects as inconsistent or malformed -> `invalid_input`. Data
   the caller supplied is never `analysis_failed`.
2. Nobody, because the file is not a kind the tool handles -- decide this from the format sniff or the
   headers before deep parsing, with `ctx.binary.require_format(...)` -> `unsupported_binary`.
3. Nobody, because the file is the right kind but damaged, truncated or inconsistent -> `analysis_failed`.
4. Nobody, because the input is valid but larger than a core limit the schema cannot express ->
   `limit_exceeded`.

Worked example A shows rules 2 and 3 side by side: a DOS-only MZ file fails `require_format("pe")`
(`unsupported_binary`), a file with a PE signature whose headers the core cannot parse is
`analysis_failed`.

Translate core exceptions at the call site, naming what failed:

```python
try:
    table = unwind.parse_pdata(section_bytes, section_rva)
except errors.ParseError as exc:          # the core's own error type
    raise AnalysisError(f"the .pdata section is malformed: {exc}") from None
```

Messages are complete, actionable sentences ("the source 0x401000 is not a node of the supplied call
graph"), never tracebacks. `details` (a JSON object) MAY carry machine-readable specifics. Each core
raises only its own error types for bad input (a suite rule), so catching the core's base error class is
precise.

## 12. Time, cancellation and determinism

- Every call has a deadline (`BN_ORCH_TOOL_TIMEOUT_S`, shortened by `timeout_s`), counted from the moment
  the call gets a worker; waiting for a free worker has a limit of the same length of its own, so queueing
  behind other calls never shortens a call's run. The server abandons a
  call that overruns it by a grace period: the call's daemon thread is not killed (Python cannot), it
  runs on, holding its concurrency slot, until the core returns -- so a core that never checks for
  cancellation costs a slot for as long as it runs. Cooperative cancellation is the only real stop. The
  server records such calls, and calls the client cancelled that run on, in `Registry.abandoned`:
  `orchestrator.status` lists them and the "no worker became free" error names them, so an operator can
  restart a server whose workers they all hold.
- Pass `ctx.should_stop` to every core that accepts a stop callback (names vary: `should_stop`,
  `cancelled`, `cancel`, `monitor`...). When the core then raises its cancellation exception, call
  `ctx.check()` -- it raises `timeout` or `cancelled` -- and re-raise the original if it does not.
- Call `ctx.check()` between expensive steps of an adapter loop.
- If partial results are meaningful when time runs out, return them with
  `ctx.mark_truncated("stopped at the time limit after ...")` instead of failing.
- Wall-clock inputs: if a core uses the current time (timestamp plausibility checks), accept an optional
  argument that pins it (`now`, Unix seconds), default to the current time, and report the value used in
  `data`. Tests always pin it.

## 13. Security rules

- Tools are read-only: no file writes, no deletions, no changes outside the process. A core that produces
  a binary artifact (unpacked image, rebuilt PE, extracted member, symbol file) is reported by size,
  SHA-256 and format sniff (`bn_orchestrator.loader.sniff_format`), never written to disk and never
  returned in bulk.
- No `subprocess`, sockets or other network access, `ctypes`, `pickle`/`marshal`, `eval`/`exec`/`compile`
  *(enforced for the package by `tests/test_repo_hygiene.py`)*.
- Adapter modules do not import `os`, `sys`, `pathlib`, `shutil`, `tempfile`, `glob`, `io`, `codecs`,
  `mmap`, `importlib`, `runpy`, `pkgutil`, `asyncio` or `signal`, and never call `open()` *(enforced for
  every `bn_orchestrator/adapters/*.py` except `base.py` by `tests/test_repo_hygiene.py`)*: everything
  they need from the file system, the plugins and the configuration comes through `ctx`.
- Files are read only through `ctx.binary` / `ctx.load`. Never call plugin code that takes a file path or
  writes files. Since the plugins' hardening releases (the pinned tags) most file I/O lives outside the
  cores, in modules the adapters cannot import (`autosave.storage`, `ordinal_resolver.map_files`); what is
  left in a core, such as `plugin_devkit.core.fsutil.write_tree`, is off limits too. Use the byte-level
  counterpart (`parse_*`, `decode_*`, `load_*` from bytes, `*_from_json`).
- Treat file content and supplied analysis as untrusted: they reach cores that bounds-check, but your own
  code must not trust sizes, counts or offsets from them either.
- Bound user-controlled work in the schema (`maxItems`, `maximum`) and with cooperative cancellation.
- Bound memory, not just input size. A request-controlled budget for decompressed or unpacked data goes
  through `ctx.within_file_limit(requested, argument)` (never more than `BN_ORCH_MAX_FILE_BYTES`). A file a
  core parses whole into Python objects (text and JSON documents take up to ~50 times their size) goes
  through `ctx.require_document(binary, what)` (`BN_ORCH_MAX_DOCUMENT_BYTES`). JSON text read from a file,
  compressed or not, is checked with `check_json_density(text, what, max_containers)` before a core parses
  it (a few kilobytes of gzip can hold 64 MiB of empty brackets); decompress gzip yourself with
  `gunzip_capped` so the check sees the text the core will parse (it refuses data of more than
  `MAX_GZIP_MEMBERS` = 64 gzip members).
- No single C-level call may run long on caller-controlled data: Python's regex engine, `Counter(data)` and
  similar calls hold the GIL throughout and freeze the whole server, event loop included. Feed them bounded
  slices (see `deep_search.regex_scan_limits` and `byte_atlas._shannon_entropy`). A scan inside a core that
  the adapter cannot cut into pieces -- one regex call over the whole buffer -- is fixed in the core, by
  searching in windows that overlap by the longest match (a regex that repeats a unit without bound, such as
  printable-string extraction, follows a run that reaches the end of a window into the next one).

## 14. Manifest fragment

`bn_orchestrator/manifest/<plugin-id>.json`, UTF-8 with LF line endings:

```json
{
  "manifest_version": 1,
  "plugin_id": "pe-triage",
  "package": "pe_triage",
  "source": {"repo": "y637F9QQ2x/pe-triage", "ref": "1.0.0"},
  "tools": [
    {"name": "pe-triage.scan", "requirement": "raw_bytes", "bn_sources": []}
  ]
}
```

- `plugin_id` / `package` from `KNOWN_PLUGINS`; the file name is `<plugin-id>.json`. *(enforced)*
- `source`: the plugin repository (`<owner>/<name>`) and the release tag (for example `1.0.0`) the
  adapter is tested against. CI clones exactly that tag (`git clone --branch <ref>`), so `ref` is a tag
  (or branch) name, never a commit hash. Bump `ref` when the adapter starts relying on a newer plugin
  release.
- `tools`: exactly the adapter's tools -- names, requirements and `bn_sources` must match the `ToolSpec`s.
  *(enforced by `tests/test_manifest.py`)*
- A plugin whose core offers nothing meaningful outside a live Binary Ninja session gets a fragment with
  `"tools": []` and a `"note"` explaining why, and no adapter module. *(enforced)*

## 15. Tests, coverage and CI

Put the tests in `tests/adapters/test_<plugin_module>.py` and get the registry from the `plugin_registry`
fixture (`tests/conftest.py`):

```python
def test_scan(plugin_registry, tiny_pe):
    registry = plugin_registry("pe-triage")            # skips locally if the checkout is missing; fails on CI
    result = registry.dispatch("pe-triage.scan", {"path": tiny_pe, "now": 0})
    assert result["ok"] is True, result["error"]
```

`plugin_registry(*plugin_ids, **config_overrides)` builds a registry whose plugin roots are the
`BN_EXTENSIONS_PATH` the test run was started with (plus the suite directory around a source checkout),
with file access restricted to `tests/fixtures` and the test's `tmp_path`, and timing off.

- Go through `registry.dispatch(...)`: it exercises validation, loading, `data_schema` enforcement and
  finalization exactly as the server does.
- Cover: success on representative input; pagination (`offset`/`limit`, `meta.truncated`); every input
  error you raise; the wrong-format path (`unsupported_binary`); core rejections (`analysis_failed` for a
  damaged file, `invalid_input` for supplied data, section 11); cancellation/timeout translation; and
  that the tool is listed but answers `plugin_unavailable` without the plugin (the plain `registry`
  fixture has no plugin roots).
- Fixtures: build inputs in the test (see `tests/fixtures/builders.py`) or commit small synthetic files
  (< 64 KiB) generated by a builder. Never commit malware, copyrighted binaries or files over 1 MiB.
- Defensive branches the real core cannot reach with schema-valid input (a cancellation, an error class
  the schema already prevents) are tested with a stand-in core: `monkeypatch.setattr(plugins,
  "import_core", ...)` returning an object with the attributes the adapter uses (worked example B).
- Tests that read uncontrolled system binaries are gated with `realbin.requires_real_binaries`
  (`BN_ORCH_REAL_BINARIES=1`) and never carry coverage. No wall-clock assertions tighter than 30 s, no
  network.
- Coverage: every adapter module at least 90 % line+branch on its own, and the whole package at least
  90 % *(both enforced by CI: a dedicated step checks each `bn_orchestrator/adapters/*.py`)*. Check
  locally: `python -m coverage run -m pytest && python -m coverage report --include="*adapters/<module>.py"`.
- Tests outside your adapter's test file must not assume which adapters exist: the whole suite has to
  stay green whatever the set of adapters is (build `Registry(builtin_tools(), config)` or a synthetic
  adapter package when a test needs a fixed catalogue). The documentation is the exception: the README's
  tool catalog lists every tool with its requirement and title, and the counts it states follow the
  catalogue *(enforced by `tests/test_readme.py`)*, so add your tools to the table of their area.
- CI (`.github/workflows/ci.yml`) runs ubuntu/Windows x Python 3.10-3.13, clones every plugin named
  in a fragment with tools (at `source.ref`) into `BN_EXTENSIONS_PATH`, and sets
  `BN_ORCH_REQUIRE_PLUGINS=1` so a missing checkout fails instead of skipping. Local green is not CI
  green: watch for `pathlib` basename differences, CRLF, and Python-version behaviour.

## 16. Worked example A: a raw_bytes tool (pe-triage)

`pe-triage` parses PE files from bytes; its core entry point is
`pe_triage.core.report.triage(data, name, *, now, entropy_threshold, ...) -> TriageReport`, which never
raises for malformed input but reports `report.error`.

The code below is a simplified illustration written against pe-triage 1.0.0, not the shipped adapter:
the shipped `bn_orchestrator/adapters/pe_triage.py` and its manifest fragment have grown since (more
tools and data keys, a later pinned tag). Read them for the current shape.

`bn_orchestrator/adapters/pe_triage.py` (simplified):

```python
"""Adapter for the pe-triage plugin (PE Anomaly Triage): a raw_bytes tool."""

from __future__ import annotations

import time
from typing import Any, Dict

from ..errors import AnalysisError
from .base import (
    PATH_SCHEMA,
    RAW_BYTES,
    CallContext,
    ToolResult,
    define_tool,
    hex_address,
    limit_schema,
    object_schema,
    offset_schema,
)

PLUGIN_ID = "pe-triage"
PACKAGE = "pe_triage"
MAX_SECTIONS = 2048  # pe_triage.core.pe_parser.MAX_SECTIONS: the core never reports more
MAX_TLS_CALLBACKS = 256  # pe_triage.core.tls.MAX_TLS_CALLBACKS

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
PAGE = {"type": "object", "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"]}

DATA_SCHEMA = {
    "type": "object",
    "required": ["file", "pe", "score", "detections", "anomalies", "sections", "tls_callbacks", "reference_time"],
    "properties": {
        "score": {"type": "integer", "minimum": 0, "maximum": 100},
        "anomalies": PAGE,
        "sections": {"type": "array", "maxItems": MAX_SECTIONS},
        "tls_callbacks": {"type": "array", "maxItems": MAX_TLS_CALLBACKS, "items": HEX},
        "reference_time": {"type": "integer", "minimum": 0},
    },
}


def _scan(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    binary = ctx.binary  # loaded by the contract from args["path"] through the secure loader
    binary.require_format("pe")  # unsupported_binary for ELF, Mach-O, DOS-only MZ and raw data
    report_module = ctx.import_core(PLUGIN_ID, PACKAGE, "report")  # lazily, at call time
    now = args.get("now")
    if now is None:
        now = int(time.time())  # wall-clock input: reported back in data.reference_time
    options: Dict[str, Any] = {"now": now}
    if "entropy_threshold" in args:
        options["entropy_threshold"] = args["entropy_threshold"]
    report = report_module.triage(binary.data, binary.name, **options)  # never raises for bad input
    if report.error:  # a PE signature, but headers the core cannot parse: the file is malformed
        raise AnalysisError(f"{binary.name} has a PE signature but its headers cannot be parsed: {report.error}")
    anomalies = [{"name": item.name, "severity": item.severity, "detail": item.detail} for item in report.anomalies]
    data = {
        "file": {"name": report.file_name, "size": report.file_size, "sha256": report.sha256,
                 "imphash": report.imphash or None},
        "pe": {
            "machine": report.machine_name,
            "pe32_plus": report.pe32_plus,
            "dll": report.is_dll,
            "subsystem": report.subsystem_name,
            "image_base": hex_address(report.image_base),
            "entry_point_rva": hex_address(report.entry_point),
            "entry_section": report.entry_section or None,
            "timestamp": report.timestamp_text,
            "dotnet": report.dotnet,
        },
        "score": report.score,
        "detections": [  # bounded by the core's fixed signature set
            {"name": item.name, "category": item.category, "confidence": item.confidence,
             "evidence": list(item.evidence)}
            for item in report.detections
        ],
        "anomalies": ctx.page(anomalies, args["offset"], args["limit"]),  # grows with the input: paginated
        "sections": [  # capped by the core at MAX_SECTIONS
            {"name": section.name, "virtual_address": hex_address(section.virtual_address),
             "virtual_size": section.virtual_size, "raw_size": section.raw_size,
             "entropy": section.entropy, "flags": section.flags}
            for section in report.sections
        ],
        "tls_callbacks": [hex_address(value) for value in report.tls_callbacks],  # capped at MAX_TLS_CALLBACKS
        "reference_time": now,
    }
    return ToolResult(data, warnings=list(report.warnings))


TOOLS = [
    define_tool(
        name="pe-triage.scan",
        title="Triage a PE file",
        description=(
            "Triage a Windows PE file from its bytes: header facts, packer/compiler/installer detections, "
            "structural anomalies with a 0-100 score, sections with entropy, and TLS callbacks."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "entropy_threshold": {
                    "type": "number",
                    "minimum": 0,
                    "maximum": 8,
                    "description": "Section entropy (bits per byte) reported as packed; default: the plugin's.",
                },
                "now": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 9007199254740991,
                    "description": "Reference time (Unix seconds) for timestamp checks; default: now. "
                    "Pin it for reproducible results.",
                },
                "offset": offset_schema("Index of the first anomaly to return."),
                "limit": limit_schema(100, 1000, "Most anomalies to return."),
            },
            ["path"],
        ),
        impl=_scan,
        data_schema=DATA_SCHEMA,
    )
]
```

What it demonstrates: the format check before the core (`unsupported_binary` for anything that is not
a PE image, including a DOS-only MZ file); the lazy core import through `PLUGIN_ID`/`PACKAGE`; the
pinned wall-clock input reported in `data`; a curated output in the forms of section 10; pagination of
the one list that grows with the input, and `maxItems` caps (taken from the core) on the others; core
warnings forwarded; the core's "error in the report" convention for a PE image it cannot parse
translated into `analysis_failed`; an optional argument whose default is the core's own (it is simply
not passed).

`bn_orchestrator/manifest/pe-triage.json`: as in section 14.

`tests/adapters/test_pe_triage.py`:

```python
"""pe-triage adapter tests (need a pe-triage checkout: see the plugin_registry fixture)."""

from __future__ import annotations


def damaged_pe() -> bytes:
    """A DOS header and a PE signature, but no optional header: a malformed PE image."""
    data = bytearray(0x58)
    data[0:2] = b"MZ"
    data[0x3C:0x40] = (0x40).to_bytes(4, "little")  # e_lfanew
    data[0x40:0x44] = b"PE\0\0"  # the COFF header after it declares SizeOfOptionalHeader = 0
    return bytes(data)


def test_scan_the_bundled_pe(plugin_registry, tiny_pe):
    result = plugin_registry("pe-triage").dispatch("pe-triage.scan", {"path": tiny_pe, "now": 0})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["pe"]["pe32_plus"] is True and data["pe"]["image_base"] == "0x140000000"
    assert data["pe"]["entry_point_rva"] == "0x1000" and data["pe"]["dll"] is False
    assert data["reference_time"] == 0
    assert "no_imports" in {item["name"] for item in data["anomalies"]["items"]}
    assert result["meta"]["bytes_read"] == 1024 and result["meta"]["truncated"] is False


def test_scan_pages_the_anomalies(plugin_registry, tiny_pe):
    result = plugin_registry("pe-triage").dispatch("pe-triage.scan", {"path": tiny_pe, "now": 0, "limit": 1})
    page = result["data"]["anomalies"]
    assert page["returned"] == 1 and page["next_offset"] == 1 and page["total"] > 1
    assert result["meta"]["truncated"] is True


def test_scan_refuses_other_formats(plugin_registry, tmp_path):
    registry = plugin_registry("pe-triage")
    for name, content in (("x.elf", b"\x7fELF" + bytes(60)), ("dos.exe", b"MZ" + bytes(62))):
        path = tmp_path / name
        path.write_bytes(content)
        result = registry.dispatch("pe-triage.scan", {"path": str(path)})
        assert result["error"]["code"] == "unsupported_binary", name


def test_scan_reports_a_damaged_pe(plugin_registry, tmp_path):
    path = tmp_path / "damaged.exe"
    path.write_bytes(damaged_pe())
    result = plugin_registry("pe-triage").dispatch("pe-triage.scan", {"path": str(path)})
    assert result["error"]["code"] == "analysis_failed"
    assert "headers cannot be parsed: the file has no optional header" in result["error"]["message"]


def test_missing_plugin_still_lists_the_tool(registry, tiny_pe):
    assert registry.get("pe-triage.scan") is not None
    result = registry.dispatch("pe-triage.scan", {"path": tiny_pe})
    assert result["error"]["code"] == "plugin_unavailable"


def test_entropy_threshold_reaches_the_core(plugin_registry, tiny_pe):
    registry = plugin_registry("pe-triage")
    default = registry.dispatch("pe-triage.scan", {"path": tiny_pe, "now": 0})
    strict = registry.dispatch("pe-triage.scan", {"path": tiny_pe, "now": 0, "entropy_threshold": 0.01})
    names = {item["name"] for item in strict["data"]["anomalies"]["items"]}
    assert "high_entropy_section" in names  # .text has entropy 0.06, above 0.01
    assert "high_entropy_section" not in {item["name"] for item in default["data"]["anomalies"]["items"]}
    assert strict["data"]["score"] > default["data"]["score"]
```

These tests reach 100 % line+branch coverage of the adapter. A call with `limit: 2` on the bundled
`tests/fixtures/tiny_pe.bin` returns (paths elided):

```json
{
  "ok": true,
  "tool": "pe-triage.scan",
  "requirement": "raw_bytes",
  "data": {
    "file": {"name": "tiny_pe.bin", "size": 1024, "imphash": null,
             "sha256": "d26e5ab8b0a40fc48b94c2028614e3b31bbd665ab58606664ceb1abf8aea157d"},
    "pe": {"machine": "x64", "pe32_plus": true, "dll": false, "subsystem": "Windows console",
           "image_base": "0x140000000", "entry_point_rva": "0x1000", "entry_section": ".text",
           "timestamp": "0x0 (1970-01-01 00:00:00 UTC)", "dotnet": false},
    "score": 30,
    "detections": [{"name": "Clang/LLVM", "category": "compiler", "confidence": 0.5,
                    "evidence": ["linker version 14.0 without a Rich header (as lld-link writes it)"]}],
    "anomalies": {
      "items": [
        {"name": "no_imports", "severity": "medium", "detail": "the image has code but imports no functions"},
        {"name": "dos_stub_missing", "severity": "low",
         "detail": "the PE header directly follows the DOS header (no DOS stub)"}
      ],
      "total": 4, "offset": 0, "limit": 2, "returned": 2, "truncated": true, "next_offset": 2
    },
    "sections": [{"name": ".text", "virtual_address": "0x1000", "virtual_size": 3, "raw_size": 512,
                  "entropy": 0.06116285224115448, "flags": "R-X"}],
    "tls_callbacks": [],
    "reference_time": 0
  },
  "warnings": [],
  "error": null,
  "meta": {
    "bytes_read": 1024,
    "truncated": true,
    "inputs": [{"path": "...", "name": "tiny_pe.bin", "size": 1024, "format": "pe",
                "sha256": "d26e5ab8b0a40fc48b94c2028614e3b31bbd665ab58606664ceb1abf8aea157d"}]
  }
}
```

## 17. Worked example B: a bn_analysis tool (call-paths)

`call-paths` searches paths in a call graph. Its core cannot build that graph from a file -- the graph
is Binary Ninja's analysis (functions and the calls inside them) -- so the tool takes it from the
caller. Core API used: `CallGraph(edges)`, `search_k_shortest(graph, src, dst, k, max_depth, *,
should_stop)` returning `SearchResult(paths, truncated, reason, steps)`, and the exceptions
`GraphError` and `SearchCancelled`, all re-exported by `call_paths.core`.

The code below is a simplified illustration written against call-paths 1.0.0, not the shipped adapter:
the shipped `bn_orchestrator/adapters/call_paths.py` has five tools, and its `find_paths` returns more
keys (`via`, `mode`, `shortest`, `reach`, `max_depth`; each path as `{length, nodes}`; `graph` with
`named_nodes`) against a later pinned tag. The README's call-paths example shows the current shape.

`bn_orchestrator/adapters/call_paths.py` (simplified):

```python
"""Adapter for the call-paths plugin (Call Paths): a bn_analysis tool."""

from __future__ import annotations

from typing import Any, Dict

from ..errors import InputError
from .base import (
    BN_ANALYSIS,
    CallContext,
    address_schema,
    define_tool,
    hex_address,
    object_schema,
    parse_address,
)

PLUGIN_ID = "call-paths"
PACKAGE = "call_paths"
MAX_EDGES = 100_000  # more than a model can relay in one call; far below the core's own graph limits
MAX_K = 100

ANALYSIS_SCHEMA = object_schema(
    {
        "edges": {
            "type": "array",
            "maxItems": MAX_EDGES,
            "description": "The call graph: one {caller, callee} pair per call (duplicates are merged). From "
            "Binary Ninja: for every function of bn_functions, call bn_callees and add {caller: the function's "
            "address, callee: each callee's address}.",
            "items": object_schema(
                {
                    "caller": address_schema("Start address of the calling function."),
                    "callee": address_schema("Start address of the called function or import."),
                },
                ["caller", "callee"],
            ),
        },
        "functions": {
            "type": "array",
            "maxItems": MAX_EDGES,
            "description": "Optional {address, name} pairs from bn_functions, used to label the nodes of the paths.",
            "items": object_schema(
                {
                    "address": address_schema("Function start address."),
                    "name": {"type": "string", "maxLength": 1024, "description": "Function or import name."},
                },
                ["address", "name"],
            ),
        },
    },
    ["edges"],
    description="Call graph data obtained from Binary Ninja.",
)

NODE = {
    "type": "object",
    "required": ["address", "name"],
    "properties": {"address": {"type": "string", "pattern": "^0x[0-9a-f]+$"}, "name": {"type": ["string", "null"]}},
}

DATA_SCHEMA = {
    "type": "object",
    "required": ["source", "target", "paths", "exhaustive", "graph"],
    "properties": {
        "paths": {"type": "array", "maxItems": MAX_K, "items": {"type": "array", "items": NODE}},
        "exhaustive": {"type": "boolean"},
    },
}


def _find_paths(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = ctx.import_core(PLUGIN_ID, PACKAGE)  # the core package re-exports CallGraph and the searches
    analysis = args["analysis"]
    edges = [(parse_address(edge["caller"], "caller"), parse_address(edge["callee"], "callee"))
             for edge in analysis["edges"]]
    names = {parse_address(item["address"], "function address"): item["name"]
             for item in analysis.get("functions", [])}
    source = parse_address(args["source"], "source")
    target = parse_address(args["target"], "target")
    graph = core.CallGraph(edges)  # MAX_EDGES keeps the graph far below the core's own node and edge limits
    for label, node in (("source", source), ("target", target)):
        if node not in graph:
            raise InputError(f"the {label} {hex_address(node)} is not a node of the supplied call graph")
    try:
        result = core.search_k_shortest(graph, source, target, args["k"], args["max_depth"],
                                        should_stop=ctx.should_stop)
    except core.SearchCancelled:
        ctx.check()  # raises the precise error: timeout or cancelled
        raise
    except core.GraphError as exc:
        raise InputError(str(exc)) from None
    if result.truncated:
        ctx.mark_truncated(f"the search stopped before it was exhaustive ({result.reason}); more paths may exist")
    if not result.paths:
        ctx.warn(f"no path of at most {args['max_depth']} calls exists in the supplied graph; calls missing "
                 "from the supplied data (indirect calls, unresolved targets) can hide real paths")
    return {
        "source": hex_address(source),
        "target": hex_address(target),
        "paths": [[{"address": hex_address(node), "name": names.get(node)} for node in path]
                  for path in result.paths],
        "exhaustive": not result.truncated,
        "graph": {"nodes": graph.node_count, "edges": graph.edge_count},
    }


TOOLS = [
    define_tool(
        name="call-paths.find_paths",
        title="Find shortest call paths",
        description=(
            "Find the k shortest call paths from one function to another in a call graph supplied by the "
            "caller (for example, from an input handler to a dangerous sink)."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["bn_functions", "bn_callees"],
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                "source": address_schema("Start address of the function the paths start at."),
                "target": address_schema("Start address of the function the paths end at."),
                "k": {"type": "integer", "minimum": 1, "maximum": MAX_K, "default": 5,
                      "description": "Number of shortest paths to return (default 5)."},
                "max_depth": {"type": "integer", "minimum": 1, "maximum": 256, "default": 32,
                              "description": "Longest path, in calls (default 32)."},
            },
            ["analysis", "source", "target"],
        ),
        impl=_find_paths,
        data_schema=DATA_SCHEMA,
    )
]
```

What it demonstrates: a precisely documented, closed `analysis` object using the shared shapes
(section 6.2), whose field descriptions say how to build each field from the `bn_sources`, with schema
bounds sized for what a model can relay and far below the core's own limits; semantic validation with
precise
`invalid_input` messages; `ctx.should_stop` passed to the core and its cancellation mapped through
`ctx.check()`; the core's truncation surfaced as `meta.truncated` plus a warning; an honest empty answer
that says how the supplied data can hide paths; hex addresses throughout.

How an orchestrating model feeds it: list the functions with the Binary Ninja MCP server
(`bn_functions`), collect each function's callees (`bn_callees`), turn them into `{caller, callee}`
pairs, and call `call-paths.find_paths` with `analysis = {"edges": [...], "functions": [...]}` and the
two endpoint addresses. Because the server cannot see the binary, it never adds edges of its own.

`bn_orchestrator/manifest/call-paths.json`:

```json
{
  "manifest_version": 1,
  "plugin_id": "call-paths",
  "package": "call_paths",
  "source": {"repo": "y637F9QQ2x/call-paths", "ref": "1.0.0"},
  "tools": [
    {"name": "call-paths.find_paths", "requirement": "bn_analysis", "bn_sources": ["bn_functions", "bn_callees"]}
  ]
}
```

`tests/adapters/test_call_paths.py`:

```python
"""call-paths adapter tests (need a call-paths checkout: see the plugin_registry fixture)."""

from __future__ import annotations

GRAPH = {
    "edges": [
        {"caller": "0x1000", "callee": "0x2000"},
        {"caller": "0x2000", "callee": "0x3000"},
        {"caller": "0x1000", "callee": "0x3000"},
        {"caller": "0x3000", "callee": 16384},
    ],
    "functions": [{"address": "0x1000", "name": "main"}, {"address": "0x4000", "name": "strcpy"}],
}


def find(plugin_registry, **arguments):
    arguments.setdefault("analysis", GRAPH)
    return plugin_registry("call-paths").dispatch("call-paths.find_paths", arguments)


def test_find_paths(plugin_registry):
    result = find(plugin_registry, source="0x1000", target="0x4000")
    assert result["ok"] is True, result["error"]
    paths = result["data"]["paths"]
    assert [[node["address"] for node in path] for path in paths] == [
        ["0x1000", "0x3000", "0x4000"],
        ["0x1000", "0x2000", "0x3000", "0x4000"],
    ]
    assert paths[0][0]["name"] == "main" and paths[0][1]["name"] is None and paths[0][-1]["name"] == "strcpy"
    assert result["data"]["exhaustive"] is True and result["data"]["graph"] == {"nodes": 4, "edges": 4}
    assert result["meta"]["analysis_source"] == "caller_supplied" and result["meta"]["truncated"] is False


def test_more_paths_than_k_marks_the_result_truncated(plugin_registry):
    result = find(plugin_registry, source="0x1000", target="0x4000", k=1)
    assert len(result["data"]["paths"]) == 1
    assert result["data"]["exhaustive"] is False and result["meta"]["truncated"] is True


def test_no_path_is_an_honest_empty_answer(plugin_registry):
    result = find(plugin_registry, source="0x4000", target="0x1000")
    assert result["ok"] is True and result["data"]["paths"] == []
    assert any("can hide real paths" in item for item in result["warnings"])


def test_unknown_endpoint(plugin_registry):
    result = find(plugin_registry, source="0x1000", target="0x9999")
    assert result["error"]["code"] == "invalid_input"
    assert "not a node of the supplied call graph" in result["error"]["message"]


def test_malformed_analysis_is_rejected_by_the_schema(plugin_registry):
    result = find(plugin_registry, analysis={"edges": [{"caller": "0x1000"}]}, source="0x1000", target="0x2000")
    assert result["error"]["code"] == "invalid_input" and "$.analysis.edges[0]" in result["error"]["message"]


def test_missing_plugin_still_lists_the_tool(registry):
    arguments = {"analysis": GRAPH, "source": "0x1000", "target": "0x4000"}
    assert registry.dispatch("call-paths.find_paths", arguments)["error"]["code"] == "plugin_unavailable"


class StandInCore:
    """Replaces the core's search to reach the adapter's error-translation branches deterministically."""

    def __init__(self, real, search):
        self.CallGraph = real.CallGraph
        self.GraphError = real.GraphError
        self.SearchCancelled = real.SearchCancelled
        self.search_k_shortest = search


def with_stand_in(monkeypatch, search):
    from bn_orchestrator import plugins

    real = plugins.import_core("call-paths", "call_paths")
    monkeypatch.setattr(plugins, "import_core", lambda plugin_id, pkg, module="": StandInCore(real, search))
    return real


def test_core_cancellation_becomes_a_timeout(plugin_registry, monkeypatch):
    import time

    registry = plugin_registry("call-paths")

    def search(*args, should_stop, **kwargs):
        while not should_stop():
            time.sleep(0.01)
        raise real.SearchCancelled("stopped")

    real = with_stand_in(monkeypatch, search)
    arguments = {"analysis": GRAPH, "source": "0x1000", "target": "0x4000"}
    result = registry.dispatch("call-paths.find_paths", arguments, deadline=time.monotonic() + 0.2)
    assert result["error"]["code"] == "timeout"


def test_core_graph_errors_become_input_errors(plugin_registry, monkeypatch):
    registry = plugin_registry("call-paths")

    def search(*args, **kwargs):
        raise real.GraphError("max_depth must be between 0 and 256")

    real = with_stand_in(monkeypatch, search)
    result = registry.dispatch("call-paths.find_paths", {"analysis": GRAPH, "source": "0x1000", "target": "0x4000"})
    assert result["error"] == {"code": "invalid_input", "message": "max_depth must be between 0 and 256"}
```

These tests reach 98 % line+branch coverage of the adapter (the remaining line is the re-raise of a
cancellation the call did not ask for, a defect path). With `k: 1` on `GRAPH` the result is:

```json
{
  "ok": true,
  "tool": "call-paths.find_paths",
  "requirement": "bn_analysis",
  "data": {
    "source": "0x1000",
    "target": "0x4000",
    "paths": [[{"address": "0x1000", "name": "main"}, {"address": "0x3000", "name": null},
               {"address": "0x4000", "name": "strcpy"}]],
    "exhaustive": false,
    "graph": {"nodes": 4, "edges": 4}
  },
  "warnings": ["the search stopped before it was exhaustive (k); more paths may exist"],
  "error": null,
  "meta": {"bytes_read": 0, "truncated": true, "analysis_source": "caller_supplied"}
}
```

Both examples were run against the real plugin cores at their 1.0.0 tags, with the tests above, when
this document was first written; they are not kept in step with the shipped adapters.

## 18. The 83 plugins

Every plugin of the suite has an adapter. The table counts each plugin's tools by requirement; the
[tool catalog in the README](../README.md#tool-catalog) lists every tool with its requirement and purpose,
grouped by area, `orchestrator.list_capabilities` describes each one's inputs, and the manifest fragment
`bn_orchestrator/manifest/<plugin-id>.json` names the plugin repository and tag the adapter is tested
against, with a note on what the adapter covers and what it leaves out.

| plugin id | package | `raw_bytes` | `bn_analysis` | `none` | tools |
|-----------|---------|------------:|--------------:|-------:|------:|
| alpc-attribute-mask-trust | alpc_attribute_mask_trust | 0 | 1 | 2 | 3 |
| alpc-custom-dispatcher-impgap | alpc_custom_dispatcher_impgap | 0 | 1 | 0 | 1 |
| anti-analysis-seeker | anti_analysis | 1 | 1 | 1 | 3 |
| api-typer | api_typer | 0 | 1 | 5 | 6 |
| autosave | autosave | 1 | 0 | 2 | 3 |
| boilerplate-hider | boilerplate_hider | 0 | 2 | 1 | 3 |
| btf-import | btf_import | 1 | 0 | 0 | 1 |
| byte-atlas | byte_atlas | 3 | 0 | 1 | 4 |
| call-paths | call_paths | 1 | 4 | 0 | 5 |
| coercion-gadget-finder | coercion_gadget_finder | 0 | 1 | 0 | 1 |
| com-guid-resolver | com_guid | 1 | 2 | 3 | 6 |
| com-mta-race | com_mta_race | 0 | 1 | 1 | 2 |
| constant-use | constant_use | 0 | 0 | 2 | 2 |
| container-pack | container_pack | 3 | 0 | 0 | 3 |
| cortexm-bringup | cortexm_bringup | 2 | 1 | 0 | 3 |
| coverage-explorer | coverage_explorer | 2 | 3 | 0 | 5 |
| crypto-finder | crypto_finder | 1 | 1 | 1 | 3 |
| dataflow-labels | dataflow_labels | 0 | 1 | 1 | 2 |
| deep-search | deep_search | 1 | 2 | 1 | 4 |
| double-fetch-userbuffer | double_fetch_userbuffer | 0 | 1 | 2 | 3 |
| driver-triage | driver_triage | 2 | 2 | 1 | 5 |
| endpoint-object-squattability | endpoint_object_squattability | 0 | 1 | 0 | 1 |
| entry-finder | entry_finder | 3 | 1 | 0 | 4 |
| enum-forge | enum_forge | 0 | 0 | 3 | 3 |
| exception-flow | exception_flow | 3 | 1 | 0 | 4 |
| flirt-loader | flirt_loader | 1 | 1 | 0 | 2 |
| func-patterns | func_patterns | 2 | 0 | 1 | 3 |
| go-recover | go_recover | 7 | 1 | 0 | 8 |
| hashforge | hashforge | 2 | 1 | 3 | 6 |
| heap-lens | heap_lens | 5 | 1 | 1 | 7 |
| il-rewrite-rules | il_rewrite | 0 | 1 | 2 | 3 |
| impersonation-discipline | impersonation_discipline | 0 | 1 | 0 | 1 |
| ioc-harvester | ioc_harvester | 1 | 1 | 2 | 4 |
| ioctl-access-effect-divergence | ioctl_access_effect_divergence | 0 | 1 | 0 | 1 |
| ioctl-amm-pairing | ioctl_amm_pairing | 0 | 1 | 0 | 1 |
| ioctl-state-sequence | ioctl_state_sequence | 0 | 1 | 0 | 1 |
| jni-natives | jni_natives | 1 | 0 | 2 | 3 |
| jumptable-solver | jumptable_solver | 0 | 1 | 2 | 3 |
| kernel-image-loader | kernel_image_loader | 3 | 0 | 0 | 3 |
| legacy-demangler | legacy_demangler | 0 | 1 | 1 | 2 |
| lib-fingerprint | lib_fingerprint | 1 | 1 | 1 | 3 |
| log-timeline | log_timeline | 2 | 0 | 0 | 2 |
| magic-strings | magic_strings | 1 | 2 | 0 | 3 |
| map-import | map_import | 1 | 1 | 0 | 2 |
| minifilter-forced-access | minifilter_forced_access | 0 | 2 | 0 | 2 |
| ndr-count-invariant | ndr_count_invariant | 1 | 0 | 1 | 2 |
| ndr-union-discriminant | ndr_union_discriminant | 1 | 0 | 1 | 2 |
| net-order | net_order | 0 | 2 | 2 | 4 |
| nim-recover | nim_recover | 1 | 1 | 1 | 3 |
| nt-types | nt_types | 4 | 1 | 4 | 9 |
| ob-handle-accessmode-confusion | ob_handle_accessmode_confusion | 0 | 1 | 0 | 1 |
| ordinal-resolver | ordinal_resolver | 4 | 1 | 0 | 5 |
| patch-ledger | patch_ledger | 4 | 0 | 1 | 5 |
| pe-rebuilder | pe_rebuilder | 4 | 2 | 0 | 6 |
| pe-triage | pe_triage | 5 | 0 | 0 | 5 |
| plugin-devkit | plugin_devkit | 1 | 0 | 6 | 7 |
| proto-recover | proto_recover | 4 | 0 | 0 | 4 |
| qt-meta | qt_meta | 2 | 0 | 0 | 2 |
| quick-actions | quick_actions | 1 | 1 | 4 | 6 |
| quick-rename | quick_rename | 1 | 2 | 1 | 4 |
| ram-init-recover | ram_init_recover | 3 | 0 | 1 | 4 |
| registry-reglink-deputy | registry_reglink_deputy | 0 | 1 | 0 | 1 |
| reparse-redirection-guard-posture | reparse_redirection_guard_posture | 0 | 1 | 0 | 1 |
| rpc-callback-triviality | rpc_callback_triviality | 0 | 1 | 0 | 1 |
| rpc-dcom-server-identity-pin-gap | rpc_dcom_server_identity_pin_gap | 0 | 1 | 0 | 1 |
| rpc-interface-inventory | rpc_interface_inventory | 1 | 0 | 0 | 1 |
| rpc-opnum-range-gap | rpc_opnum_range_gap | 0 | 1 | 0 | 1 |
| rpc-transport-reachability | rpc_transport_reachability | 0 | 1 | 0 | 1 |
| security-verdict-discipline | security_verdict_discipline | 0 | 1 | 2 | 3 |
| string-decoder | string_decoder | 3 | 1 | 4 | 8 |
| string-recognizers | string_recognizers | 5 | 1 | 1 | 7 |
| struct-merge | struct_merge | 0 | 3 | 0 | 3 |
| swift-recover | swift_recover | 2 | 0 | 1 | 3 |
| symbol-exporter | symbol_exporter | 3 | 1 | 1 | 5 |
| symbolic-constants | symbolic_constants | 1 | 0 | 2 | 3 |
| syscall-resolver | syscall_resolver | 4 | 1 | 0 | 5 |
| trace-replay | trace_replay | 8 | 0 | 0 | 8 |
| trust-boundary-provenance | trust_boundary_provenance | 0 | 1 | 0 | 1 |
| upx-unpacker | upx_unpacker | 2 | 0 | 0 | 2 |
| vtable-hunter | vtable_hunter | 0 | 1 | 1 | 2 |
| wire-identity-trust | wire_identity_trust | 0 | 2 | 2 | 4 |
| work-list | work_list | 0 | 0 | 4 | 4 |
| xref-inspector | xref_inspector | 0 | 3 | 0 | 3 |
| **all 83** | | **117** | **78** | **82** | **277** |

Before the adapters existed, this section held a survey of each core's public API as a starting point;
the shipped adapters supersede it (for example `autosave` and `quick-actions`, once expected to offer
no tools, offer 3 and 6).
