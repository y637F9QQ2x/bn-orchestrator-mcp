# bn-orchestrator-mcp

An [MCP](https://modelcontextprotocol.io) server that lets an LLM orchestrate a suite of 84 Binary Ninja
reverse-engineering extensions (`pe-triage`, `deep-search`, `call-paths`,
`go-recover`, ...). It exposes the pure-Python analysis cores of those plugins as MCP tools, so that one
model, in one conversation, can triage a binary, recover its metadata, resolve API hashes, ordinals and
system calls, decode strings, hunt for indicators and reason over call graphs, cross-references and IL.
It speaks JSON-RPC 2.0 over stdio and is built on the official MCP Python SDK.

The server does not include Binary Ninja and does not disassemble, lift or decompile code. A tool that
needs Binary Ninja analysis takes it from the caller in its `analysis` argument.

It offers **291 tools**: 6 `orchestrator.*` tools of its own and 285 tools over the cores of the 84
plugins. By requirement, 127 tools read a file (`raw_bytes`), 78 take data from Binary Ninja
(`bn_analysis`) and 86 need only their arguments (`none`); the [tool catalog](#tool-catalog) lists them
all, grouped by area.

Each plugin core becomes a group of tools named `<plugin-id>.<verb>` (`pe-triage.scan`,
`call-paths.find_paths`), and six `orchestrator.*` tools discover, plan and batch them
([built-in tools](#built-in-tools), [meta-tools](#orchestration-meta-tools)). Every tool is tagged with
what it needs: `raw_bytes` (the server reads the file itself), `bn_analysis` (the model passes data it
fetched from Binary Ninja, typically through a separate Binary Ninja MCP server) or `none`
([the requirement model](#the-requirement-model)). The server reads files only inside the directories
you allow and keeps every resource within fixed limits ([security](#security)).

```
                        MCP client (the LLM)
                       /                    \
       bn-orchestrator-mcp                   a Binary Ninja MCP server (optional)
       (this server, stdio)                  functions, call graphs, xrefs, IL,
         |                                   strings, decompiler output
         |-- raw_bytes tools: read files under BN_ORCH_ALLOWED_ROOTS (read-only)
         |-- bn_analysis tools: compute on exactly the `analysis` data the model passes
         |                      (fetched from the Binary Ninja MCP server)
         '-- runs the 84 plugin cores from the checkouts under BN_EXTENSIONS_PATH
```

> **Status:** 1.4.0. The server has adapters for all 84 plugins of the suite; [Development](#development)
> describes the tests and the CI matrix. New tools follow
> [docs/adapter-contract.md](docs/adapter-contract.md).

Contents: [Installation](#installation), [Connecting a client](#connecting-a-client),
[The requirement model](#the-requirement-model), [Tool catalog](#tool-catalog), [Results](#results),
[Built-in tools](#built-in-tools), [Orchestration meta-tools](#orchestration-meta-tools),
[Configuration](#configuration), [Security](#security), [Development](#development), [License](#license)

## Installation

You need Python 3.10 or newer, this server, and checkouts of the plugins whose cores it runs.

### 1. The plugin checkouts

The server imports each plugin's pure-Python core from a checkout of the plugin's repository; it does not
bundle them. Every plugin is a repository `https://github.com/y637F9QQ2x/<plugin-id>`, and the adapters
are tested against the release tag its manifest fragment names (`bn_orchestrator/manifest/<plugin-id>.json`,
`source.ref`; the loop below lists each as `<plugin-id>@<tag>`). Clone them side by side, each into a
directory named after its plugin id:

```sh
mkdir -p ~/bn-extensions && cd ~/bn-extensions
for spec in alpc-attribute-mask-trust@1.0.1 alpc-custom-dispatcher-impgap@1.0.1 \
    anti-analysis-seeker@1.0.5 api-typer@1.0.4 autosave@1.0.4 boilerplate-hider@1.0.4 \
    byte-atlas@1.0.4 call-paths@1.0.3 coercion-gadget-finder@1.0.1 com-guid-resolver@1.0.5 \
    com-mta-race@1.0.1 container-pack@1.0.4 coverage-explorer@1.0.6 dataflow-labels@1.0.4 \
    deep-search@1.0.3 double-fetch-userbuffer@1.0.1 driver-triage@1.0.3 \
    endpoint-object-squattability@1.0.1 entry-finder@1.0.4 \
    exception-flow@1.1.4 flirt-loader@1.0.4 go-recover@1.2.3 hashforge@1.0.5 heap-lens@1.0.4 \
    il-rewrite-rules@1.0.4 impersonation-discipline@1.0.1 ioc-harvester@1.0.4 \
    ioctl-access-effect-divergence@1.0.1 ioctl-amm-pairing@1.0.1 ioctl-state-sequence@1.0.1 \
    legacy-demangler@1.0.4 \
    lib-fingerprint@1.2.4 log-timeline@1.0.4 magic-strings@1.0.5 minifilter-forced-access@1.0.1 \
    ndr-count-invariant@1.0.1 ndr-union-discriminant@1.0.1 nt-types@1.1.4 \
    ob-handle-accessmode-confusion@1.0.1 ordinal-resolver@1.0.5 \
    patch-ledger@1.0.4 pe-rebuilder@1.0.5 pe-triage@1.1.5 plugin-devkit@1.1.2 quick-actions@1.0.4 \
    quick-rename@1.0.4 registry-reglink-deputy@1.0.1 reparse-redirection-guard-posture@1.0.1 \
    rpc-callback-triviality@1.0.1 rpc-dcom-server-identity-pin-gap@1.0.1 rpc-interface-inventory@1.0.1 \
    rpc-opnum-range-gap@1.0.1 rpc-transport-reachability@1.0.1 security-verdict-discipline@1.0.1 \
    string-decoder@1.0.4 \
    string-recognizers@1.0.4 struct-merge@1.0.4 symbol-exporter@1.0.3 syscall-resolver@1.0.5 \
    trust-boundary-provenance@1.0.1 \
    upx-unpacker@1.0.2 wire-identity-trust@1.0.1 work-list@1.0.4 xref-inspector@1.1.4 \
    btf-import@1.0.2 constant-use@1.0.2 cortexm-bringup@1.0.2 crypto-finder@1.0.2 \
    enum-forge@1.0.5 func-patterns@1.0.2 jni-natives@1.0.2 jumptable-solver@1.0.2 \
    kernel-image-loader@1.0.2 map-import@1.0.2 net-order@1.0.5 nim-recover@1.0.5 \
    pdb-export@1.0.0 proto-recover@1.0.5 qt-meta@1.0.5 ram-init-recover@1.0.2 swift-recover@1.0.2 \
    symbolic-constants@1.0.1 trace-replay@1.0.5 vtable-hunter@1.0.2; do
  id=${spec%@*}; ref=${spec#*@}
  git clone --quiet --depth 1 --branch "$ref" "https://github.com/y637F9QQ2x/$id.git" "$id"
done
```

On Windows (PowerShell), the same loop is
`foreach ($spec in "anti-analysis-seeker@1.0.5", "api-typer@1.0.4", ...) { $id, $ref = $spec.Split("@"); git clone --quiet --depth 1 --branch $ref "https://github.com/y637F9QQ2x/$id.git" $id }`.

The directory that holds the checkouts (`~/bn-extensions` above) is what `BN_EXTENSIONS_PATH` names.
Plugins installed through Binary Ninja's Extension Manager live in directories named
`<owner>_<repository>`, which the server does not search; point it at plain checkouts. The tools of a
plugin that is not found answer `plugin_unavailable` ([the requirement model](#the-requirement-model)).

### 2. The server

From a source checkout of this repository:

```sh
python -m pip install .
```

or straight from GitHub, or from a wheel built once and installed wherever it is needed:

```sh
python -m pip install "git+https://github.com/y637F9QQ2x/bn-orchestrator-mcp.git"
python -m pip wheel . --no-deps -w dist && python -m pip install --no-index --find-links dist bn-orchestrator-mcp
```

This installs the `bn-orchestrator-mcp` command (also runnable as `python -m bn_orchestrator` or
`python -m bn_orchestrator.server`). When the server runs from a source checkout inside the suite
directory, that directory is searched for plugins as well.

### 3. Check it before connecting a client

```sh
BN_EXTENSIONS_PATH=~/bn-extensions bn-orchestrator-mcp --check
```

(PowerShell: `$env:BN_EXTENSIONS_PATH = "$HOME\bn-extensions"; bn-orchestrator-mcp --check`.)
`--check` imports every plugin core and prints `orchestrator.status`; it exits with status 1 when a
plugin that has tools is unavailable, and the `reason` of its row says why. `bn-orchestrator-mcp
--list-tools` prints the `tools/list` catalog as JSON.

On Windows an MCP client may fail to find the command: `pip` puts `bn-orchestrator-mcp.exe` into the
`Scripts` directory of the Python installation or virtual environment it installed into, and a client
started from the Start menu often does not have that directory on its `PATH`. Either give the client the
full path (`python -c "import shutil; print(shutil.which('bn-orchestrator-mcp'))"` prints it, for example
`%LOCALAPPDATA%\Programs\Python\Python313\Scripts\bn-orchestrator-mcp.exe`), or run the
module with that Python: command `C:\...\python.exe` with the arguments `-m bn_orchestrator`.

## Connecting a client

The server runs as a subprocess of the client and talks over stdin/stdout. Configure it with environment
variables (see [Configuration](#configuration)); at least `BN_EXTENSIONS_PATH` (where the plugins are) and
`BN_ORCH_ALLOWED_ROOTS` (which directories `raw_bytes` tools may read; without it they answer
`access_denied`). The examples use the server name `bn-orchestrator`.

| variable | set it in the client configuration? | what for |
|----------|-------------------------------------|----------|
| `BN_EXTENSIONS_PATH` | yes | the directory (or `os.pathsep`-separated directories) holding the plugin checkouts of [step 1](#1-the-plugin-checkouts); a plugin that is not found there answers `plugin_unavailable` |
| `BN_ORCH_ALLOWED_ROOTS` | yes | the directories `raw_bytes` tools may read files from, for example your samples directory |
| `BN_ORCH_TOOL_NAME_STYLE` | when the client rejects dots in tool names | `underscore` lists `pe-triage__scan` instead of `pe-triage.scan` |
| `BN_ORCH_REAL_BINARIES` | no | read only by the test suite, where `1` enables the opt-in tests that read real system binaries ([Development](#development)); the server ignores it |

### Claude Code

```sh
claude mcp add bn-orchestrator --scope user \
  -e BN_EXTENSIONS_PATH=$HOME/bn-extensions \
  -e BN_ORCH_ALLOWED_ROOTS=$HOME/samples \
  -e BN_ORCH_TOOL_NAME_STYLE=underscore \
  -- bn-orchestrator-mcp
```

On Windows (PowerShell), with the full path when `bn-orchestrator-mcp` is not on the `PATH`:

```powershell
claude mcp add bn-orchestrator --scope user `
  -e BN_EXTENSIONS_PATH=$HOME\bn-extensions `
  -e BN_ORCH_ALLOWED_ROOTS=C:\samples `
  -e BN_ORCH_TOOL_NAME_STYLE=underscore `
  -- $env:LOCALAPPDATA\Programs\Python\Python313\Scripts\bn-orchestrator-mcp.exe
```

The server name comes first; `-e` takes several values, so the command follows `--` (with its own
arguments after it, such as `-- python -m bn_orchestrator`). `--scope` decides who sees the server:

| scope | stored in | for |
|-------|-----------|-----|
| `local` (the default) | your user configuration, for the current project only | you, in this project |
| `project` | `.mcp.json` in the project root, meant to be committed | everyone working on the project (Claude Code asks each of them to approve it) |
| `user` | your user configuration | you, in every project |

A project-scoped server is a `.mcp.json` like this one; `${VAR}` and `${VAR:-default}` are expanded from
the environment, so each person keeps their own paths:

```json
{
  "mcpServers": {
    "bn-orchestrator": {
      "command": "bn-orchestrator-mcp",
      "args": [],
      "env": {
        "BN_EXTENSIONS_PATH": "${BN_EXTENSIONS_PATH}",
        "BN_ORCH_ALLOWED_ROOTS": "${BN_ORCH_ALLOWED_ROOTS}",
        "BN_ORCH_TOOL_NAME_STYLE": "underscore"
      }
    }
  }
}
```

`claude mcp list` shows whether the server connects, and `/mcp` in a session shows its tools.
`BN_ORCH_TOOL_NAME_STYLE=underscore` lists the tools as `pe-triage__scan` instead of `pe-triage.scan`,
names every LLM API accepts; both forms are accepted in calls. With the `mcp__bn-orchestrator__` prefix,
every name stays within 64 characters except
`mcp__bn-orchestrator__security-verdict-discipline__classify_predicates` (70 characters); for a client
that enforces a 64-character limit, register the server under a shorter name such as `bno` (the longest
name is then 58 characters).

### Other clients

Clients that read an `mcpServers` object take the same command and environment:

```json
{
  "mcpServers": {
    "bn-orchestrator": {
      "command": "bn-orchestrator-mcp",
      "env": {
        "BN_EXTENSIONS_PATH": "C:\\path\\to\\bn-extensions",
        "BN_ORCH_ALLOWED_ROOTS": "C:\\samples"
      }
    }
  }
}
```

or, running the module with a particular Python (useful when the console script is not on the client's
`PATH`, or to pick a virtual environment):

```json
{
  "mcpServers": {
    "bn-orchestrator": {
      "command": "python",
      "args": ["-m", "bn_orchestrator"],
      "env": {"BN_EXTENSIONS_PATH": "C:\\path\\to\\bn-extensions", "BN_ORCH_ALLOWED_ROOTS": "C:\\samples"}
    }
  }
}
```

(`"command"` may be the full path of that Python, such as `"C:\\Python313\\python.exe"` or
`"/path/to/venv/bin/python"`.)

### Together with a Binary Ninja MCP server

The 78 `bn_analysis` tools need data that only Binary Ninja has: functions, call graphs, cross-references,
IL, decompiler output, strings. Run a Binary Ninja MCP server next to this one and let the model fetch the
data there and hand it over in the `analysis` argument. Every `bn_analysis` tool names Binary Ninja MCP
tools that provide its data (its `bn_sources`, shown in its description and by `orchestrator.catalog`),
and every field of its `analysis` argument says how to fill it. Tool names differ from one Binary Ninja
MCP server to another, so read the `bn_sources` as the kind of data to fetch: when your server uses other
names, use its tool that returns the same data (for example `list_methods` or `search_functions_by_name`
for functions, `list_strings` or `list_all_strings` for strings, `get_il` for IL).

```json
{
  "mcpServers": {
    "binary_ninja_mcp": {
      "command": "<the command your Binary Ninja MCP server documents>",
      "args": []
    },
    "bn-orchestrator": {
      "command": "bn-orchestrator-mcp",
      "env": {
        "BN_EXTENSIONS_PATH": "C:\\path\\to\\bn-extensions",
        "BN_ORCH_ALLOWED_ROOTS": "C:\\samples"
      }
    }
  }
}
```

A worked example: which call chains lead from `main` to `CreateFileW`? `call-paths.find_paths` needs the
calls between functions (`edges`) and, to name the nodes of its result, the functions and imports
(`functions`). The tool names below are examples; use the ones your Binary Ninja MCP server offers. The
model lists the functions with `list_methods` and the imports with `list_imports`, collects the calls of
each function (from a callees tool such as `bn_callees` where the server has one, or from the call
instructions that `get_il` shows), and passes that data in `analysis`:

```json
{
  "name": "call-paths.find_paths",
  "arguments": {
    "analysis": {
      "functions": [
        {"address": "0x140001000", "name": "main"},
        {"address": "0x140001200", "name": "parse_config"},
        {"address": "0x140003000", "name": "CreateFileW"}
      ],
      "edges": [
        {"caller": "0x140001000", "callee": "0x140001200"},
        {"caller": "0x140001200", "callee": "0x140003000"}
      ]
    },
    "source": "0x140001000",
    "target": "0x140003000"
  }
}
```

The call-paths core computes the answer from exactly that graph, and `meta.analysis_source` is
`caller_supplied`:

```json
{
  "ok": true,
  "tool": "call-paths.find_paths",
  "requirement": "bn_analysis",
  "data": {
    "mode": "k_shortest",
    "paths": [{"length": 2, "nodes": [{"address": "0x140001000", "name": "main"},
                                      {"address": "0x140001200", "name": "parse_config"},
                                      {"address": "0x140003000", "name": "CreateFileW"}]}],
    "exhaustive": true,
    "graph": {"nodes": 3, "edges": 2, "named_nodes": 3}
  },
  "warnings": [],
  "error": null,
  "meta": {"bytes_read": 0, "truncated": false, "analysis_source": "caller_supplied"}
}
```

(`data` shortened.) `raw_bytes` tools need nothing from Binary Ninja: give them the path of the file that
is open there, inside `BN_ORCH_ALLOWED_ROOTS`.

## The requirement model

Every tool carries a requirement tag, stated in its description, in its `_meta`
(`bn-orchestrator/requirement`) and in `orchestrator.catalog`:

| requirement   | what the caller passes | what the server does |
|---------------|------------------------|----------------------|
| `raw_bytes`   | `path`: an absolute path on the machine running the server | reads the file itself through the secure loader (read-only; never executed) |
| `bn_analysis` | `analysis`: data obtained from Binary Ninja, for example through a Binary Ninja MCP server; the tool names the Binary Ninja tools that provide it (`bn_sources`) | runs the plugin core on exactly that data; results are labeled `meta.analysis_source = "caller_supplied"` and are only as complete as the data |
| `none`        | ordinary arguments (a mangled name, a hash value, a rule) | needs neither a file nor Binary Ninja data |

A typical session: `orchestrator.list_capabilities` (every tool, what it needs and whether it can run
here), `orchestrator.analyze` on the file (a first look with the whole `raw_bytes` battery), then
individual tools or `orchestrator.run_pipeline`, and `bn_analysis` tools fed with data fetched from
Binary Ninja.

A missing plugin leaves its tools in place: `tools/list` always returns the complete catalog, the tools
of a plugin whose core is not found (or does not import) answer `plugin_unavailable`, and
`orchestrator.list_capabilities` and `orchestrator.status` say why.

## Tool catalog

291 tools: 6 `orchestrator.*` tools ([built-in tools](#built-in-tools) and
[meta-tools](#orchestration-meta-tools)) and 285 plugin tools, of which 125 read a file (`raw_bytes`), 78
take Binary Ninja data (`bn_analysis`) and 82 need only their arguments (`none`). Counting the
orchestrator's own: 127 `raw_bytes`, 78 `bn_analysis`, 86 `none`. Each tool's description and argument
schema (`tools/list`, `orchestrator.list_capabilities`) say exactly what it takes and returns; the purpose
column is its title.

<!-- The tables below must list exactly the registered plugin tools (tests/test_readme.py checks them). -->

### Triage, formats and unpacking

| plugin | tool | requirement | purpose |
|--------|------|-------------|---------|
| pe-triage (PE Anomaly Triage) | `pe-triage.list_exports` | `raw_bytes` | List PE exports with the ordinal base and directory problems |
|  | `pe-triage.list_imports` | `raw_bytes` | List PE imports with the imphash and per-DLL counts |
|  | `pe-triage.list_resources` | `raw_bytes` | List the resources of a PE file |
|  | `pe-triage.parse_rich_header` | `raw_bytes` | Decode the Rich header of a PE file |
|  | `pe-triage.scan` | `raw_bytes` | Triage a PE file |
| driver-triage (Driver Triage) | `driver-triage.assess_risk` | `bn_analysis` | Assess the IOCTL attack surface of a driver |
|  | `driver-triage.decode_ioctl` | `none` | Decode Windows IOCTL control codes |
|  | `driver-triage.find_ioctl_tables` | `raw_bytes` | Find IOCTL dispatch tables in a driver file |
|  | `driver-triage.resolve_dispatch` | `bn_analysis` | Resolve WDM dispatch routines from DRIVER_OBJECT stores |
|  | `driver-triage.scan` | `raw_bytes` | Triage a Windows kernel driver file |
| entry-finder (Main Finder) | `entry-finder.find_entry_points` | `bn_analysis` | Find the program's main entry point |
|  | `entry-finder.find_go_functions` | `raw_bytes` | Find Go entry functions in the pclntab |
|  | `entry-finder.identify_runtimes` | `raw_bytes` | Identify the language runtimes of a binary |
|  | `entry-finder.parse_header` | `raw_bytes` | Parse an executable header |
| anti-analysis-seeker (Anti-Analysis Seeker) | `anti-analysis-seeker.list_rules` | `none` | List the anti-analysis detection rules |
|  | `anti-analysis-seeker.scan` | `raw_bytes` | Scan a file for anti-analysis checks |
|  | `anti-analysis-seeker.scan_bn_analysis` | `bn_analysis` | Scan Binary Ninja data for anti-analysis checks |
| container-pack (Container Formats Pack) | `container-pack.identify` | `raw_bytes` | Identify a container format |
|  | `container-pack.list_entries` | `raw_bytes` | List the entries of a container |
|  | `container-pack.scan` | `raw_bytes` | Find embedded containers |
| upx-unpacker (UPX Unpacker) | `upx-unpacker.identify_packer` | `raw_bytes` | Identify UPX packing in a file |
|  | `upx-unpacker.unpack` | `raw_bytes` | Unpack a UPX-packed PE or ELF file in memory |
| pe-rebuilder (PE Rebuilder) | `pe-rebuilder.list_exports` | `raw_bytes` | List the exports of a DLL at a load address |
|  | `pe-rebuilder.list_imports` | `raw_bytes` | List the import and delay-load directories |
|  | `pe-rebuilder.parse_fixups` | `raw_bytes` | Check relocations, TLS callbacks and load config |
|  | `pe-rebuilder.parse_headers` | `raw_bytes` | Parse the headers of a PE file or module dump |
|  | `pe-rebuilder.rebuild` | `bn_analysis` | Rebuild a PE file from a module dump (dry run) |
|  | `pe-rebuilder.resolve_imports` | `bn_analysis` | Resolve the IAT slots of a module dump to imports |
| exception-flow (Exception Flow) | `exception-flow.find_state_ranges` | `bn_analysis` | Find the x86 EH state ranges of a function |
|  | `exception-flow.list_runtime_functions` | `raw_bytes` | List the runtime functions of a PE |
|  | `exception-flow.parse_unwind_info` | `raw_bytes` | Decode the exception metadata at an address |
|  | `exception-flow.scan` | `raw_bytes` | Recover exception handlers from a binary |
| byte-atlas (Byte Atlas) | `byte-atlas.compute_byte_pairs` | `raw_bytes` | Compute byte-pair statistics of a file |
|  | `byte-atlas.compute_entropy` | `raw_bytes` | Compute the entropy profile of a file |
|  | `byte-atlas.find_regions` | `raw_bytes` | Find high-entropy regions |
|  | `byte-atlas.resolve_pixel` | `none` | Resolve a Hilbert map pixel to source bytes |

### Strings, indicators and search

| plugin | tool | requirement | purpose |
|--------|------|-------------|---------|
| string-recognizers (String Recognizers) | `string-recognizers.decode_bytes` | `none` | Decode encoded bytes |
|  | `string-recognizers.decode_range` | `raw_bytes` | Decode an encoded byte range of a file |
|  | `string-recognizers.find_stack_strings` | `bn_analysis` | Find stack strings in supplied stack stores |
|  | `string-recognizers.identify_string` | `raw_bytes` | Identify the string at an address |
|  | `string-recognizers.list_string_tables` | `raw_bytes` | List the string tables of a PE file |
|  | `string-recognizers.resolve_pointers` | `raw_bytes` | Resolve pointer values to strings |
|  | `string-recognizers.scan` | `raw_bytes` | Scan a file for structured strings |
| string-decoder (String Decoder) | `string-decoder.decode_at` | `raw_bytes` | Decode the string at a file offset |
|  | `string-decoder.decode_bytes` | `none` | Decode bytes with a recipe |
|  | `string-decoder.decode_call_sites` | `bn_analysis` | Decode the strings passed to a decryptor |
|  | `string-decoder.decode_table` | `raw_bytes` | Decode a table of encoded strings |
|  | `string-decoder.find_keys` | `none` | Search the key of simple string ciphers |
|  | `string-decoder.find_keys_at` | `raw_bytes` | Search the key of the string at a file offset |
|  | `string-decoder.list_steps` | `none` | List the recipe steps |
|  | `string-decoder.parse_recipe` | `none` | Check and normalize a decoder recipe |
| ioc-harvester (IOC Harvester) | `ioc-harvester.decode_ipv4` | `none` | Decode a constant or bytes as an IPv4 address |
|  | `ioc-harvester.find_iocs` | `none` | Find indicators of compromise in text |
|  | `ioc-harvester.scan` | `raw_bytes` | Scan a file for indicators of compromise |
|  | `ioc-harvester.scan_strings` | `bn_analysis` | Scan Binary Ninja strings for indicators of compromise |
| magic-strings (Magic Strings Namer) | `magic-strings.classify_strings` | `bn_analysis` | Classify strings that carry function names |
|  | `magic-strings.decode_string` | `raw_bytes` | Decode and classify the string at a file offset |
|  | `magic-strings.resolve_names` | `bn_analysis` | Propose function names from debug strings |
| deep-search (Deep Search) | `deep-search.find_bytes` | `raw_bytes` | Find a byte pattern in a file |
|  | `deep-search.find_mapped_bytes` | `bn_analysis` | Find a byte pattern in mapped memory |
|  | `deep-search.find_text` | `bn_analysis` | Find text in disassembly or IL listings |
|  | `deep-search.parse_pattern` | `none` | Parse and explain a search pattern |
| crypto-finder (Crypto Finder) | `crypto-finder.scan_file` | `raw_bytes` | Scan a file for cryptographic constant tables |
|  | `crypto-finder.score_functions` | `bn_analysis` | Rank cryptographic algorithms per function from MLIL |
|  | `crypto-finder.identify_constant` | `none` | Identify a value as a named cryptographic constant |

### Hashing, API and system-call resolution

| plugin | tool | requirement | purpose |
|--------|------|-------------|---------|
| hashforge (HashForge) | `hashforge.compute_hash` | `none` | Hash one export name with every HashForge algorithm |
|  | `hashforge.find_tables` | `raw_bytes` | Find tables of API hashes in a file |
|  | `hashforge.identify` | `none` | Identify an API-hash algorithm |
|  | `hashforge.list_exports` | `raw_bytes` | List a PE image's export names, optionally with their hashes |
|  | `hashforge.resolve_constants` | `bn_analysis` | Resolve hashed constants in functions |
|  | `hashforge.resolve_hashes` | `none` | Resolve API hashes to names |
| api-typer (API Typer) | `api-typer.classify_names` | `none` | Classify API and module names |
|  | `api-typer.compute_hash` | `none` | Compute API-name hashes under one algorithm, seed and XOR key |
|  | `api-typer.list_resolvers` | `none` | List the known resolution APIs |
|  | `api-typer.resolve_calls` | `bn_analysis` | Resolve run-time API resolution calls |
|  | `api-typer.resolve_hashes` | `none` | Resolve API hashes to export names |
|  | `api-typer.resolve_ordinals` | `none` | Resolve export ordinals to names |
| ordinal-resolver (Ordinal Resolver) | `ordinal-resolver.list_exports` | `raw_bytes` | List a DLL's exports by ordinal |
|  | `ordinal-resolver.parse_map` | `raw_bytes` | Parse an ordinal map, import library or .def file |
|  | `ordinal-resolver.resolve_imports` | `raw_bytes` | Resolve a PE file's imports by ordinal |
|  | `ordinal-resolver.resolve_ordinals` | `raw_bytes` | Look up ordinals in a map, import library or .def file |
|  | `ordinal-resolver.resolve_symbols` | `bn_analysis` | Resolve ordinal placeholder symbols from Binary Ninja |
| syscall-resolver (Windows Syscall Resolver) | `syscall-resolver.list_builds` | `raw_bytes` | List the builds in an SSN table file |
|  | `syscall-resolver.parse_ssn_table` | `raw_bytes` | Extract the SSN table of a syscall DLL |
|  | `syscall-resolver.resolve_syscalls` | `raw_bytes` | Resolve SSNs and syscall names |
|  | `syscall-resolver.scan` | `raw_bytes` | Find Windows syscall stubs in a file |
|  | `syscall-resolver.scan_regions` | `bn_analysis` | Find Windows syscall stubs in view bytes |
| com-guid-resolver (COM GUID Resolver) | `com-guid-resolver.find_guids` | `raw_bytes` | Find known COM GUIDs in a file |
|  | `com-guid-resolver.find_names` | `none` | Search the GUID database by name |
|  | `com-guid-resolver.find_string_guids` | `bn_analysis` | Find GUIDs written as text in strings |
|  | `com-guid-resolver.list_methods` | `none` | List the vtable methods of a COM interface |
|  | `com-guid-resolver.resolve_calls` | `bn_analysis` | Resolve COM calls to CLSIDs, IIDs and interfaces |
|  | `com-guid-resolver.resolve_guids` | `none` | Resolve GUIDs and ProgIDs to names |
| nt-types (NT Native Types) | `nt-types.classify_segment_accesses` | `bn_analysis` | Classify FS/GS accesses as TEB or KPCR members |
|  | `nt-types.find_syscall_stubs` | `raw_bytes` | Find direct system-call stubs |
|  | `nt-types.list_exports` | `raw_bytes` | List PE exports with the ntdll prototypes they resolve to |
|  | `nt-types.list_imports` | `raw_bytes` | List PE imports with the ntdll prototypes they resolve to |
|  | `nt-types.list_members` | `none` | List the members of a bundled NT type |
|  | `nt-types.list_types` | `none` | List the bundled NT types and prototypes |
|  | `nt-types.parse_pe` | `raw_bytes` | Parse the PE headers and directories |
|  | `nt-types.resolve_members` | `none` | Resolve member paths and offsets of an NT type |
|  | `nt-types.resolve_prototypes` | `none` | Resolve ntdll prototypes for names |

### Go, libraries and demangling

| plugin | tool | requirement | purpose |
|--------|------|-------------|---------|
| go-recover (Go Metadata Recovery) | `go-recover.identify` | `raw_bytes` | Identify a Go binary |
|  | `go-recover.list_functions` | `raw_bytes` | List Go functions from the pclntab |
|  | `go-recover.list_itabs` | `raw_bytes` | List Go interface tables |
|  | `go-recover.list_types` | `raw_bytes` | List Go type descriptors |
|  | `go-recover.parse_buildinfo` | `raw_bytes` | Parse Go build info |
|  | `go-recover.resolve_functions` | `bn_analysis` | Plan Go names for Binary Ninja functions |
|  | `go-recover.resolve_lines` | `raw_bytes` | Resolve source lines of a Go function |
|  | `go-recover.scan` | `raw_bytes` | Recover Go metadata |
| lib-fingerprint (Library Fingerprint) | `lib-fingerprint.list_signatures` | `none` | List the built-in library signatures |
|  | `lib-fingerprint.scan` | `raw_bytes` | Detect statically linked libraries in a file |
|  | `lib-fingerprint.scan_symbols` | `bn_analysis` | Detect libraries from Binary Ninja symbols |
| legacy-demangler (Legacy Demangler) | `legacy-demangler.demangle` | `none` | Demangle a legacy C++ symbol name |
|  | `legacy-demangler.demangle_symbols` | `bn_analysis` | Demangle the legacy symbol names of a binary |

### Call graphs, cross-references, data flow and coverage

| plugin | tool | requirement | purpose |
|--------|------|-------------|---------|
| call-paths (Call Paths) | `call-paths.classify_image` | `raw_bytes` | Classify an executable image |
|  | `call-paths.find_connections` | `bn_analysis` | Find source-to-sink connections |
|  | `call-paths.find_paths` | `bn_analysis` | Find shortest call paths |
|  | `call-paths.find_recursive_groups` | `bn_analysis` | Find recursive function groups |
|  | `call-paths.find_sinks` | `bn_analysis` | Find sinks reachable from a function |
| xref-inspector (Xref Inspector) | `xref-inspector.classify_field_xrefs` | `bn_analysis` | Classify references to a structure member |
|  | `xref-inspector.classify_paths` | `bn_analysis` | Classify IL operation chains of references |
|  | `xref-inspector.classify_xrefs` | `bn_analysis` | Classify cross-references by access type |
| dataflow-labels (Dataflow Labels) | `dataflow-labels.parse_rules` | `none` | Parse a dataflow rules document |
|  | `dataflow-labels.scan` | `bn_analysis` | Find labeled data reaching sinks |
| coverage-explorer (Coverage Explorer) | `coverage-explorer.compute_coverage` | `bn_analysis` | Compute per-function block coverage |
|  | `coverage-explorer.compute_set` | `bn_analysis` | Combine coverage sets with set algebra |
|  | `coverage-explorer.find_frontier` | `bn_analysis` | Find the coverage frontier |
|  | `coverage-explorer.match_modules` | `raw_bytes` | Match coverage modules to a binary |
|  | `coverage-explorer.parse_coverage` | `raw_bytes` | Parse a coverage file |
| boilerplate-hider (Boilerplate Hider) | `boilerplate-hider.find_boilerplate` | `bn_analysis` | Find compiler boilerplate in one function's HLIL |
|  | `boilerplate-hider.list_patterns` | `none` | List the boilerplate patterns |
|  | `boilerplate-hider.scan` | `bn_analysis` | Scan many functions for compiler boilerplate |
| jumptable-solver (Jump Table Solver) | `jumptable-solver.decode_table` | `none` | Decode a switch jump table from an idiom |
|  | `jumptable-solver.parse_idiom` | `none` | Parse and validate a switch idiom text |
|  | `jumptable-solver.validate_targets` | `bn_analysis` | Validate decoded jump targets against the view |

### Renaming, types and IL rewriting

| plugin | tool | requirement | purpose |
|--------|------|-------------|---------|
| quick-rename (Quick Rename) | `quick-rename.classify_variables` | `bn_analysis` | Classify which variables may be renamed |
|  | `quick-rename.parse_signatures` | `raw_bytes` | Parse a Quick Rename signature file |
|  | `quick-rename.propose_names` | `bn_analysis` | Propose variable names for decompiled functions |
|  | `quick-rename.resolve_signatures` | `none` | Look up built-in parameter names of functions |
| struct-merge (Struct Merge) | `struct-merge.diff` | `bn_analysis` | Compare two structures member by member |
|  | `struct-merge.find_duplicates` | `bn_analysis` | Find duplicate and similar structures |
|  | `struct-merge.merge` | `bn_analysis` | Preview a merge of several structures |
| il-rewrite-rules (IL Rewrite Rules) | `il-rewrite-rules.find_simplifications` | `bn_analysis` | Find simplifications in MLIL expressions |
|  | `il-rewrite-rules.list_rules` | `none` | List the bundled rewrite rule packs |
|  | `il-rewrite-rules.verify_rules` | `none` | Verify rewrite rules for equivalence |
| impersonation-discipline (Impersonation Discipline Verdict) | `impersonation-discipline.classify` | `bn_analysis` | Classify a Windows handler's impersonation discipline |
| quick-actions (Quick Actions) | `quick-actions.compute_nop_padding` | `none` | Compute NOP padding for a shortened instruction |
|  | `quick-actions.find_immediates` | `raw_bytes` | Find immediate fields of an instruction in a file |
|  | `quick-actions.find_next_use` | `bn_analysis` | Find the next use of a variable |
|  | `quick-actions.parse_value` | `none` | Parse a constant value as Edit Constant does |
|  | `quick-actions.plan_edit` | `none` | Plan an in-place constant edit of instruction bytes |
|  | `quick-actions.render_displays` | `none` | Render a constant in every integer display |
| enum-forge (Enum Forge) | `enum-forge.plan_enum` | `none` | Plan an enumeration from observed constants |
|  | `enum-forge.parse_enum_text` | `none` | Parse C enum text into a definition |
|  | `enum-forge.render_enum` | `none` | Render enum members as C text |
| net-order (Network Order Constants) | `net-order.render_constant` | `bn_analysis` | Render a network-order constant as htons, htonl or inet_addr |
|  | `net-order.classify_type` | `none` | Classify a struct field or type as network order |
|  | `net-order.decode_data` | `bn_analysis` | Decode raw bytes as a sockaddr and network-order values |
|  | `net-order.list_rules` | `none` | List the built-in network-order field and type rules |
| symbolic-constants (Symbolic Constants) | `symbolic-constants.lookup_value` | `none` | List the named constants an integer value can stand for |
|  | `symbolic-constants.parse_number` | `none` | Parse an integer literal and show its signed and unsigned views |
|  | `symbolic-constants.parse_header_defines` | `raw_bytes` | Extract the integer #define constants of a C header |
| constant-use (Constant Use) | `constant-use.decode_string` | `none` | Decode a string from bytes at a pointer |
|  | `constant-use.render_enum` | `none` | Name an integer as enumeration members |
| vtable-hunter (VTable Hunter) | `vtable-hunter.find_tables` | `bn_analysis` | Find and plan C++ virtual tables from Binary Ninja facts |
|  | `vtable-hunter.parse_vtable_symbol` | `none` | Parse a C++ virtual table symbol name |

### Signatures and symbols

| plugin | tool | requirement | purpose |
|--------|------|-------------|---------|
| flirt-loader (FLIRT Loader) | `flirt-loader.identify_functions` | `bn_analysis` | Identify library functions with FLIRT signatures |
|  | `flirt-loader.parse_signatures` | `raw_bytes` | Parse a FLIRT signature file |
| symbol-exporter (Symbol Exporter) | `symbol-exporter.compute_export` | `bn_analysis` | Compute an ELF/DWARF symbol export |
|  | `symbol-exporter.identify` | `raw_bytes` | Identify a binary for symbol-file matching |
|  | `symbol-exporter.list_symbols` | `raw_bytes` | List the symbols of an ELF symbol file |
|  | `symbol-exporter.parse_map` | `raw_bytes` | Parse a linker map file |
|  | `symbol-exporter.verify_script` | `none` | Verify a GDB or LLDB symbol-loading script |
| pdb-export (PDB Export) | `pdb-export.parse_pdb` | `raw_bytes` | Parse a PDB file's identity, sections and symbol counts |
|  | `pdb-export.list_functions` | `raw_bytes` | List the functions of a PDB file with their prototypes |
|  | `pdb-export.list_variables` | `raw_bytes` | List the global variables of a PDB file |
|  | `pdb-export.list_publics` | `raw_bytes` | List the public symbols of a PDB file |
|  | `pdb-export.list_types` | `raw_bytes` | List the structures, unions and enumerations of a PDB file |
|  | `pdb-export.list_typedefs` | `raw_bytes` | List the typedef names of a PDB file |
|  | `pdb-export.decode_type` | `raw_bytes` | Decode a PDB type's members, bit-fields or enumerators |
|  | `pdb-export.identify_image` | `raw_bytes` | Identify the PDB a PE image expects |
| map-import (Symbol Map Import) | `map-import.detect` | `raw_bytes` | Identify a linker map or symbol list dialect |
|  | `map-import.plan` | `bn_analysis` | Plan a symbol map import onto a view layout |
| func-patterns (Function Start Patterns) | `func-patterns.scan` | `raw_bytes` | Scan code bytes for Ghidra function-start patterns |
|  | `func-patterns.parse_pattern_file` | `raw_bytes` | Parse a Ghidra function-start pattern file |
|  | `func-patterns.list_architectures` | `none` | List Ghidra pattern architectures and context rules |

### Debugging, heap, patches and logs

| plugin | tool | requirement | purpose |
|--------|------|-------------|---------|
| heap-lens (Heap Lens) | `heap-lens.decode_chunk` | `raw_bytes` | Decode one heap chunk in a snapshot |
|  | `heap-lens.decode_pointer` | `none` | Decode a safe-linked heap pointer |
|  | `heap-lens.identify_glibc` | `raw_bytes` | Identify the glibc version in a file |
|  | `heap-lens.list_chunks` | `raw_bytes` | List the chunks of a glibc heap snapshot |
|  | `heap-lens.scan` | `raw_bytes` | Analyse a glibc heap snapshot |
|  | `heap-lens.scan_arenas` | `raw_bytes` | Analyse every arena of a glibc heap snapshot |
|  | `heap-lens.scan_memory` | `bn_analysis` | Analyse a glibc heap in relayed process memory |
| patch-ledger (Patch Ledger) | `patch-ledger.convert_patch_file` | `raw_bytes` | Convert a patch file to another format |
|  | `patch-ledger.diff` | `raw_bytes` | Diff an original and a patched file |
|  | `patch-ledger.encode_patches` | `none` | Encode byte patches as a patch file |
|  | `patch-ledger.parse_patch_file` | `raw_bytes` | Parse a patch file |
|  | `patch-ledger.verify_patches` | `raw_bytes` | Verify which patches a binary holds |
| log-timeline (Log Timeline) | `log-timeline.find_entries` | `raw_bytes` | Find entries in a Log Timeline file |
|  | `log-timeline.parse_timeline` | `raw_bytes` | Parse a Log Timeline file |
| trace-replay (Tenet Trace Explorer) | `trace-replay.summarize` | `raw_bytes` | Summarize a Tenet execution trace |
|  | `trace-replay.registers_at` | `raw_bytes` | Read trace registers at a step |
|  | `trace-replay.memory_at` | `raw_bytes` | Reconstruct trace memory at a step |
|  | `trace-replay.accesses_at` | `raw_bytes` | List a trace step's memory accesses |
|  | `trace-replay.find_execution` | `raw_bytes` | Find a trace step executing an address |
|  | `trace-replay.find_access` | `raw_bytes` | Find a trace step accessing an address |
|  | `trace-replay.step_over` | `raw_bytes` | Step over a call in a trace |
|  | `trace-replay.execution_count` | `raw_bytes` | Count a trace address's executions |

### Metadata and format recovery

| plugin | tool | requirement | purpose |
|--------|------|-------------|---------|
| qt-meta (Qt Metadata Recovery) | `qt-meta.recover` | `raw_bytes` | Recover Qt meta objects from a binary |
|  | `qt-meta.parse_class_at` | `raw_bytes` | Decode the Qt meta object at an address |
| proto-recover (Protobuf Descriptor Recovery) | `proto-recover.recover` | `raw_bytes` | Recover embedded protobuf descriptors |
|  | `proto-recover.export_proto` | `raw_bytes` | Export recovered descriptors as .proto source |
|  | `proto-recover.descriptor_set` | `raw_bytes` | Export a protobuf FileDescriptorSet |
|  | `proto-recover.decode_descriptor` | `raw_bytes` | Decode one protobuf descriptor at an address |
| swift-recover (Swift Metadata Recover) | `swift-recover.recover` | `raw_bytes` | Recover Swift 5 reflection metadata |
|  | `swift-recover.report` | `raw_bytes` | Dump recovered Swift declarations |
|  | `swift-recover.locate_sections` | `none` | Classify Swift reflection sections |
| nim-recover (Nim Recover) | `nim-recover.demangle` | `none` | Demangle Nim symbol names |
|  | `nim-recover.analyze` | `raw_bytes` | Recover Nim information from a binary |
|  | `nim-recover.classify_symbols` | `bn_analysis` | Classify Nim symbols into modules |
| btf-import (BTF Type Import) | `btf-import.parse_btf` | `raw_bytes` | Parse Linux BTF and plan the type import |
| jni-natives (JNI Native Map) | `jni-natives.scan_tables` | `raw_bytes` | Map JNI native methods from an ELF shared object |
|  | `jni-natives.parse_descriptor` | `none` | Parse a JVM method descriptor into a JNI prototype |
|  | `jni-natives.decode_export` | `none` | Decode a JNI Java_ export name |

### Firmware and embedded

| plugin | tool | requirement | purpose |
|--------|------|-------------|---------|
| cortexm-bringup (Cortex-M Bring-up) | `cortexm-bringup.analyze` | `raw_bytes` | Bring up a raw Cortex-M firmware image |
|  | `cortexm-bringup.parse_svd` | `raw_bytes` | Parse a CMSIS-SVD file for Cortex-M bring-up |
|  | `cortexm-bringup.decode_register_writes` | `bn_analysis` | Decode Cortex-M VTOR, MPU and SAU register writes |
| kernel-image-loader (Kernel Image Loader) | `kernel-image-loader.analyze` | `raw_bytes` | Analyze a raw Linux kernel image |
|  | `kernel-image-loader.list_symbols` | `raw_bytes` | List a kernel image's kallsyms symbols |
|  | `kernel-image-loader.report` | `raw_bytes` | Report a kernel image load as text |
| ram-init-recover (RAM Init Recovery) | `ram-init-recover.recover` | `raw_bytes` | Recover Arm firmware startup RAM init tables |
|  | `ram-init-recover.decode_selection` | `raw_bytes` | Decode an init table in a chosen byte range |
|  | `ram-init-recover.scan_startup_at` | `raw_bytes` | Read init tables from startup code at an address |
|  | `ram-init-recover.decompress` | `none` | Decompress an armlink RW data stream |

### Work tracking and plugin development

| plugin | tool | requirement | purpose |
|--------|------|-------------|---------|
| work-list (Work List) | `work-list.find_items` | `none` | Find work items matching a search |
|  | `work-list.list_tags` | `none` | List the tags a work list places |
|  | `work-list.merge_lists` | `none` | Merge two work lists three-way |
|  | `work-list.parse_list` | `none` | Parse a work list document |
| autosave (Autosave) | `autosave.compute_retention` | `none` | Compute which database backups Autosave keeps |
|  | `autosave.lint_settings` | `none` | Lint Autosave settings |
|  | `autosave.verify_database` | `raw_bytes` | Verify a Binary Ninja database file |
| plugin-devkit (Author Devkit) | `plugin-devkit.identify_license` | `none` | Identify the license a license name refers to |
|  | `plugin-devkit.lint_manifest` | `none` | Lint plugin.json text of a Binary Ninja plugin |
|  | `plugin-devkit.lint_manifest_file` | `raw_bytes` | Lint a Binary Ninja plugin's plugin.json file |
|  | `plugin-devkit.lint_readme` | `none` | Lint a Binary Ninja plugin's README |
|  | `plugin-devkit.lint_requirements` | `none` | Lint a Binary Ninja plugin's requirements.txt |
|  | `plugin-devkit.list_rules` | `none` | List the plugin lint rules |
|  | `plugin-devkit.verify_version` | `none` | Verify a plugin version string |

### Windows local-IPC and kernel logic

Tools in this group look for Windows local-privilege-escalation paths and logic flaws. The `raw_bytes`
tools inventory the RPC/COM attack surface of a PE file and audit its NDR wire contracts. The
`bn_analysis` tools run trust-boundary analyses over Binary Ninja facts the caller supplies: coercion
gadgets, wire-identity trust, MTA races, IOCTL access-mode mismatches, mini-filter forced-access
omissions and user-buffer double fetches.

| plugin | tool | requirement | purpose |
|--------|------|-------------|---------|
| rpc-interface-inventory (RPC Interface Inventory) | `rpc-interface-inventory.scan` | `raw_bytes` | List RPC server interfaces embedded in a PE file |
| rpc-opnum-range-gap (RPC Opnum Range-Gap Finder) | `rpc-opnum-range-gap.find_gaps` | `bn_analysis` | Find RPC opnums that escape the callback range check |
| ndr-count-invariant (NDR Count-Invariant Checker) | `ndr-count-invariant.decode_type_string` | `none` | Decode an NDR type format string and check count/size invariants |
|  | `ndr-count-invariant.scan` | `raw_bytes` | Scan a PE for NDR count/size invariant violations in RPC interfaces |
| ndr-union-discriminant (NDR Union Discriminant Auditor) | `ndr-union-discriminant.scan` | `raw_bytes` | Audit NDR union discriminants in a PE |
|  | `ndr-union-discriminant.scan_bytes` | `none` | Audit NDR union discriminants in a byte region |
| coercion-gadget-finder (Coercion Gadget Finder) | `coercion-gadget-finder.scan` | `bn_analysis` | Find RPC forced-authentication coercion gadgets |
| wire-identity-trust (Wire-Identity Trust Flagger) | `wire-identity-trust.classify_calls` | `bn_analysis` | Classify a handler's identity-related API calls |
|  | `wire-identity-trust.classify_sources` | `none` | Classify authorization source-kind names as wire or local |
|  | `wire-identity-trust.flag` | `bn_analysis` | Flag a handler that trusts a wire-supplied caller identity |
|  | `wire-identity-trust.list_source_kinds` | `none` | List the recognized wire-identity source kinds |
| com-mta-race (COM MTA Shared-State Race Finder) | `com-mta-race.classify_model` | `none` | Classify a COM ThreadingModel for MTA concurrency |
|  | `com-mta-race.find_races` | `bn_analysis` | Find MTA shared-state races in a COM object |
| ioctl-amm-pairing (Access-Mode-Mismatch Pairing) | `ioctl-amm-pairing.find_pairings` | `bn_analysis` | Find access-mode-mismatch IOCTL open/handler pairings |
| minifilter-forced-access (Mini-Filter Forced-Access-Check Omission) | `minifilter-forced-access.list_sites` | `bn_analysis` | List mini-filter re-opens with their access-check state |
|  | `minifilter-forced-access.scan` | `bn_analysis` | Find forced-access-check omissions in mini-filter re-opens |
| double-fetch-userbuffer (User-Buffer Double-Fetch Finder) | `double-fetch-userbuffer.classify_carriers` | `none` | Classify user-buffer carrier tags |
|  | `double-fetch-userbuffer.list_carriers` | `none` | List the user-buffer carrier taxonomy |
|  | `double-fetch-userbuffer.scan` | `bn_analysis` | Find validate-then-reopen user-buffer double fetches |

### Windows logic-flaw verdicts (RPC, ALPC, registry, IOCTL, object manager)

Each plugin in this group composes Binary Ninja facts the caller supplies (`bn_analysis`) into a
per-site or per-handler verdict for one Windows logic-flaw class and parses no bytes. The plugins cover
RPC security-callback triviality, RPC transport reachability, RPC/DCOM server-identity pin gaps,
RPC-endpoint and named-object squattability, custom ALPC dispatcher impersonation gaps, ALPC
attribute-mask trust, registry REG_LINK confused-deputy sites, IOCTL access-effect divergence and
state-gate sequencing, Ob-handle AccessMode confusion, reparse redirection guard posture,
security-verdict discipline and trust-boundary provenance. A few also expose their classification
tables as `none` tools.

| plugin | tool | requirement | purpose |
|--------|------|-------------|---------|
| alpc-attribute-mask-trust (ALPC Attribute Mask Trust Audit) | `alpc-attribute-mask-trust.audit` | `bn_analysis` | Audit ALPC attribute-mask trust in a message-attribute handler |
|  | `alpc-attribute-mask-trust.classify_flags` | `none` | Classify ALPC message-attribute flag names by trust category |
|  | `alpc-attribute-mask-trust.list_flags` | `none` | List the recognized ALPC message-attribute flags |
| alpc-custom-dispatcher-impgap (Custom ALPC Dispatcher Impersonation Gap) | `alpc-custom-dispatcher-impgap.scan` | `bn_analysis` | Audit custom ALPC dispatchers for an impersonation gap |
| endpoint-object-squattability (Endpoint And Named-Object Squattability Map) | `endpoint-object-squattability.scan` | `bn_analysis` | Map RPC-endpoint and named-object first-writer squattability |
| ioctl-access-effect-divergence (IOCTL Access-Effect Divergence) | `ioctl-access-effect-divergence.scan` | `bn_analysis` | Scan IOCTL handlers for declared-access vs wielded-effect divergence |
| ioctl-state-sequence (IOCTL State Sequencing) | `ioctl-state-sequence.scan` | `bn_analysis` | Scan a driver's IOCTL handlers for state-gate bypasses |
| ob-handle-accessmode-confusion (Ob-Handle AccessMode Confusion) | `ob-handle-accessmode-confusion.scan` | `bn_analysis` | Find Ob-handle AccessMode KernelMode confusions |
| registry-reglink-deputy (Registry REG_LINK Confused-Deputy Sites) | `registry-reglink-deputy.scan` | `bn_analysis` | Scan registry key opens for REG_LINK confused-deputy sites |
| reparse-redirection-guard-posture (Reparse Redirection Guard Posture) | `reparse-redirection-guard-posture.scan` | `bn_analysis` | Assess a binary's reparse-follow and Redirection Guard posture |
| rpc-callback-triviality (RPC Security-Callback Triviality Verdict) | `rpc-callback-triviality.classify` | `bn_analysis` | Classify RPC security-callback authorization triviality |
| rpc-dcom-server-identity-pin-gap (Server Identity Pin Gap) | `rpc-dcom-server-identity-pin-gap.scan` | `bn_analysis` | Scan a client module for RPC/DCOM server-identity pin gaps |
| rpc-transport-reachability (RPC Transport Reachability) | `rpc-transport-reachability.scan` | `bn_analysis` | Map RPC server transports to interfaces and flag network exposure |
| security-verdict-discipline (Security Verdict Discipline) | `security-verdict-discipline.classify` | `bn_analysis` | Classify a Windows handler's security-verdict discipline |
|  | `security-verdict-discipline.classify_predicates` | `none` | Classify callee names as security predicates or impersonation APIs |
|  | `security-verdict-discipline.list_families` | `none` | List the recognized security-predicate families |
| trust-boundary-provenance (Trust-Boundary Provenance Map) | `trust-boundary-provenance.scan` | `bn_analysis` | Map a component's per-handler input trust tiers and boundary reads |

## Results

Every tool returns the same JSON envelope, both as `structuredContent` and as JSON text:

```json
{
  "ok": true,
  "tool": "orchestrator.file_info",
  "requirement": "raw_bytes",
  "data": {"format": "pe", "size": 1024, "sha256": "..."},
  "warnings": [],
  "error": null,
  "meta": {"bytes_read": 1024, "truncated": false, "elapsed_ms": 1.2, "inputs": [{"path": "...", "sha256": "..."}]}
}
```

- `ok` false means `data` is null and `error` holds a stable `code` (`invalid_input`, `invalid_path`,
  `file_not_found`, `access_denied`, `unsupported_binary`, `plugin_unavailable`, `analysis_failed`,
  `limit_exceeded`, `timeout`, `cancelled`, `unknown_tool`, `internal_error`) and a message.
- `meta.truncated` true means `data` is incomplete (a page, or a list cut to the server limits); every
  cut is listed in `meta.truncations`.
- Output is deterministic (sorted keys); `meta.elapsed_ms` is the only run-dependent field and can be
  turned off. Addresses are hex strings; integers never exceed 2^53.
- Integers in arguments are limited to +-(2^53-1), the range every JSON parser holds exactly (JSON
  libraries that read numbers as doubles, such as JavaScript's, round larger ones on the way). Addresses and
  other 64-bit values are written as `0x` hex (or decimal) strings, which every argument that can hold them
  accepts: `"0xfffff80000001000"`, not `18446735277616529408`.
- Invalid arguments are tool errors (`isError: true`) that the model can correct; an unknown tool name or
  a malformed `tools/call` is a JSON-RPC `-32602` error, an unknown method `-32601`, invalid JSON
  `-32700`, a message that is not a valid request (such as one whose `id` is `null`) `-32600`, and a
  request other than `ping` sent before `initialize` `-32002`. A request the client cancels
  (`notifications/cancelled`) while it runs is not answered, as MCP asks.

## Built-in tools

| tool | requirement | purpose |
|------|-------------|---------|
| `orchestrator.status` | `none` | server version, configuration, and for each of the 84 plugins whether its core is available, where it was found and which tools use it; the tool calls the server gave up on (time limit or cancellation) that still occupy a worker |
| `orchestrator.catalog` | `none` | every tool with its requirement, `bn_sources` and arguments |
| `orchestrator.file_info` | `raw_bytes` | format (PE, MZ, ELF, Mach-O, fat Mach-O, raw, empty) with header facts, size and MD5/SHA-1/SHA-256, without returning content |

## Orchestration meta-tools

These run other tools through the same registry and dispatch as a client call (validation, the secure
loader, data schemas, bounded envelopes), so they can do nothing a client could not do with single calls.

| tool | requirement | purpose |
|------|-------------|---------|
| `orchestrator.list_capabilities` | `none` | the catalog for planning: every tool with its plugin, requirement, title, description, availability on this host and an input summary (argument types, required arguments, defaults, allowed values, the fields of `analysis` with the Binary Ninja tools that provide them); which plugin cores are available or unavailable here, and why; the file access mode. Paged; filters by requirement, plugin and availability |
| `orchestrator.analyze` | `raw_bytes` | a first look at one file: a curated battery of read-only `raw_bytes` tools (container and format identification, entropy regions, debug identity, entry point and runtimes, PE triage, packers, imports, Rich header, driver triage, exception handling, UPX, Go, library fingerprints, anti-analysis signatures, system-call stubs, COM GUIDs, structured strings, IoCs) run on one shared read of the file; tools that do not apply to the format are skipped. Returns the file identity, a short synthesis (summary sentences, key facts, suggested next tools), findings deduplicated across tools with every tool that reported each one, the errors of tools that failed, and every tool's envelope |
| `orchestrator.run_pipeline` | `none` | an ordered list of `{tool, arguments}` steps in one call. With `binary_path` the file is read once and shared: a step that takes `path` and omits it gets the file, and the value `"$binary"` stands for it in any top-level argument. Every step's envelope is returned |

Bounds and isolation: steps run one after another inside the meta-tool's own call (one concurrency
slot), each under its own time limit (`step_timeout_s`) within the call's deadline and with the client's
cancellation; steps that could not start in time are reported as skipped. A failing step (an error, a
timeout, a missing plugin or a defect) is recorded with its error, and the remaining steps still run
unless the pipeline sets `stop_on_error`. Step results are bounded (page sizes, list, string and
nesting limits) and, when the report would exceed `BN_ORCH_MAX_RESPONSE_BYTES`, compacted largest first
(the report says which). Meta-tools never run meta-tools.

## Configuration

All settings are environment variables. An invalid value stops the server with a message instead of
being ignored.

| variable | meaning | default |
|----------|---------|---------|
| `BN_ORCH_ALLOWED_ROOTS` | directories files may be read from (`os.pathsep`-separated absolute paths: `;` on Windows, `:` elsewhere) | none |
| `BN_ORCH_ALLOW_ANY_PATH` | `1` to allow any absolute path instead (mutually exclusive with the above) | `0` |
| `BN_ORCH_REFUSE_HARD_LINKS` | `1` to refuse files that have more than one hard link (see [Security](#security)) | `0` |
| `BN_ORCH_MAX_FILE_BYTES` | largest file a tool may read; also the most decompressed or unpacked data one call may hold (`container-pack.list_entries`, `upx-unpacker.unpack` lower larger requests) | 268435456 (256 MiB) |
| `BN_ORCH_MAX_DOCUMENT_BYTES` | largest document a tool parses whole into memory (coverage files, JSON timelines, patch files, FLIRT signatures, PDB files): parsed, such documents take up to ~50 times their size | 16777216 (16 MiB) |
| `BN_ORCH_TOOL_TIMEOUT_S` | time limit of one tool call | 120 |
| `BN_ORCH_MAX_CONCURRENCY` | tool calls running at once (each may hold the file it reads in memory) | 4 |
| `BN_ORCH_MAX_RESPONSE_BYTES` | largest result returned | 2097152 (2 MiB) |
| `BN_ORCH_MAX_MESSAGE_BYTES` | largest JSON-RPC message accepted | 67108864 (64 MiB) |
| `BN_ORCH_MAX_LIST_ITEMS` | longest list in a result before it is cut | 10000 |
| `BN_ORCH_MAX_STRING_CHARS` | longest string in a result before it is cut | 262144 |
| `BN_ORCH_TIMING` | `0` to omit `meta.elapsed_ms` | `1` |
| `BN_ORCH_TOOL_NAME_STYLE` | `dotted` (`pe-triage.scan`) or `underscore` (`pe-triage__scan`, for clients that reject dots in tool names; both forms are accepted in calls) | `dotted` |
| `BN_ORCH_LOG_LEVEL` | log level on stderr | `WARNING` |
| `BN_EXTENSIONS_PATH` | plugin search roots (`os.pathsep`-separated absolute paths); an entry that does not exist is skipped and reported by `orchestrator.status` instead of stopping the server | none |

The test suite reads two more variables; the server ignores both:

| variable | meaning | default |
|----------|---------|---------|
| `BN_ORCH_REAL_BINARIES` | `1` to also run the opt-in tests that read uncontrolled system binaries (`notepad.exe`, `kernel32.dll`, `ntdll.dll` on Windows; `/bin/ls`, `/usr/bin/true`, `/bin/sh` elsewhere). They differ from machine to machine, so CI never sets it; bundled synthetic fixtures carry the coverage | unset |
| `BN_ORCH_REQUIRE_PLUGINS` | `1` to make an adapter test fail, instead of skip, when its plugin checkout is missing (CI sets it) | unset |

## Security

The server is meant to be pointed at hostile input: malware samples and other untrusted binaries, and
tool arguments written by a model whose context may hold text planted in those binaries (prompt
injection). It is built so that neither can make it do more than read the files it is allowed to read,
within fixed limits.

### File access

File access is fail-closed. Without `BN_ORCH_ALLOWED_ROOTS` (or an explicit
`BN_ORCH_ALLOW_ANY_PATH=1`), `raw_bytes` tools answer `access_denied`. With allowed roots, the fully
resolved path must lie inside one of them; this is checked before the file is touched.

A path must be absolute and must name a regular file. The loader refuses `.` and `..` components,
symbolic links, junctions, devices, FIFOs and directories, and on Windows also UNC and device-namespace
paths, reserved device names and alternate data streams. Files are opened without following links and
without blocking, size-checked before reading, and refused if they change while being read. After the
open the path is resolved again, so a directory swapped for a link or junction between the check and the
open is caught before any byte is read.

A hard link is the file itself under another name, so nothing distinguishes a hard link inside an
allowed root from a file that lives there: a hard link to a file elsewhere (which takes write access to
the root, and on most systems access to the file, to create) reads that file. When others can write into
an allowed root, set `BN_ORCH_REFUSE_HARD_LINKS=1`: files with more than one link are then refused
(`access_denied`). Windows system files are hard links into `WinSxS`, so analyze copies of them in that
mode.

### Targets and outputs

Files are only read; nothing from them is executed or imported. No tool writes, renames or deletes a
file. What a core produces from a file (an unpacked image, a rebuilt PE, an extracted member, a symbol
file) is reported by size, SHA-256 and format; it is neither written to disk nor returned in bulk.

### Plugin cores

Plugin cores are imported from their checkouts without modifying `sys.path` (a plugin cannot shadow the
standard library) and without running the plugins' Binary Ninja glue; while a core is being imported,
an attempt by it to import `binaryninja` fails. A plugin that is missing or fails to import leaves the
server running ([the requirement model](#the-requirement-model)), and a core that is slow to import
delays only its own plugin's calls.

### Limits

Message size, argument depth and size, file size and files per call (4; each step of
`orchestrator.run_pipeline` counts its own), response size, list and string lengths, time per call and
concurrency are all bounded. A call that overruns its time limit is abandoned: Python cannot stop a
thread, so it runs on in a daemon thread that keeps occupying its concurrency slot until its code
returns (cores that take a stop callback get one and stop at the deadline; a call runs on only in code
that does not check), but it does not block the protocol or keep the process alive after the client
disconnects. The same holds for a call the client cancels. `orchestrator.status` lists the calls given up
on that still run, and the "no worker became free" error names them; if they hold every worker, restart
the server (reconnect it from the client).

Incoming messages are bounded before they are parsed. A message with more than 1,000,000 objects and
arrays or 4,000,000 values is refused unparsed (`-32600`; brackets and commas inside strings do not
count). `tools/call` requests in progress are limited (by default 32 calls, or 8 per worker, and 128 MiB
of requests), and a request beyond that is answered at once with `-32000` (server busy); a request id
still in use is refused (`-32600`).

Decompressed and unpacked data are capped: by `BN_ORCH_MAX_FILE_BYTES` where a tool takes a size, and
otherwise by the core's own limit (SSN databases 32 MiB, ordinal maps 16 MiB, mapped images 256 MiB); a
gzip SSN database holds at most 64 gzip members. JSON read from files (ordinal maps, SSN databases) is
refused unparsed when it holds more objects and arrays than a valid document can, and whole-document
parsers stop at `BN_ORCH_MAX_DOCUMENT_BYTES`.

Python's regex engine holds the GIL for a whole search, which stalls every other thread, the protocol
included, so long regular-expression calls are bounded in deep-search and in the adapters' own scans.
`deep-search` bounds the work of every regex call from the expression itself (smaller blocks, the start
of very long lines, for expressions that can rescan text from every start position) and refuses
expressions too costly for any useful buffer; argument schema patterns are anchored and repeat no group
without a bound. The adapters' own scans of whole code ranges (exception-flow) run in 1 MiB windows that
overlap by the longest match and check the deadline between windows; scans inside the plugin cores are
bounded only by the cores themselves.

### Process

The package uses no `eval`, `exec`, subprocesses, sockets or other network access. Standard output is
reserved for the protocol; stray output from any code goes to stderr.

## Development

```sh
python -m pip install ".[test]"
BN_EXTENSIONS_PATH=~/bn-extensions python -m coverage run -m pytest
python -m coverage report      # fails below 90 % line+branch coverage
BN_EXTENSIONS_PATH=~/bn-extensions BN_ORCH_REAL_BINARIES=1 python -m pytest   # adds the opt-in real-binary tests
```

Adapter tests need the plugin checkouts: they look in `BN_EXTENSIONS_PATH` and in the suite directory
around this repository, and skip when a plugin is missing; with `BN_ORCH_REQUIRE_PLUGINS=1` (set in CI)
they fail instead. Tests that read uncontrolled system binaries run only with
`BN_ORCH_REAL_BINARIES=1`, and the test on real UPX output only with `UPX_UNPACKER_CORPUS` naming a
directory of the upx-unpacker corpus files (which that plugin does not distribute; its
`tests/corpus/PROVENANCE.md` says why); everything else uses bundled synthetic fixtures (`tests/fixtures/`). CI
(`.github/workflows/ci.yml`) runs the matrix ubuntu/Windows x Python 3.10-3.13 against the plugin
tags named in the manifest fragments and checks the coverage of the whole package and of every adapter
module (at least 90 % line+branch each).

Writing an adapter for a plugin: see [docs/adapter-contract.md](docs/adapter-contract.md).

## License

MIT. Copyright (c) 2026 Kazuma Matsumoto. See [LICENSE](LICENSE).
