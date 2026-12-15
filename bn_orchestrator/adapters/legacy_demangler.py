"""Adapter for the legacy-demangler plugin (Legacy Demangler): a ``none`` tool and a ``bn_analysis`` tool.

The plugin core demangles symbol *names* (Borland C++, Delphi, Metrowerks CodeWarrior); it never reads a file.
The plugin's first release also demangled Watcom C++ and GNU g++ 2.x names; those schemes were removed from the
plugin (its core lists them as ``RETIRED_SCHEMES``), so these tools neither accept nor return them.  Two tools
expose the core:

* ``legacy-demangler.demangle`` (``none``): every interpretation of one mangled name and the one the plugin
  would choose without binary context -- what the plugin's Look Up Mangled Name command shows
  (``core.plan.candidates_for`` + ``core.detector.choose`` with ``Options.static_preferences``).
* ``legacy-demangler.demangle_symbols`` (``bn_analysis``): a dry run of Demangle All Symbols over the raw
  symbol names of one binary, as Binary Ninja lists them.  The binary's names vote on how Borland-mangled
  names are written (C++ signatures or Delphi paths), exactly as in the plugin (``core.plan.resolve``), so the
  tool needs the binary's symbol list -- Binary Ninja data supplied by the caller.  Nothing is derived from
  file bytes.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Tuple

from ..errors import InputError, LimitExceededError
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

PLUGIN_ID = "legacy-demangler"
PACKAGE = "legacy_demangler"

#: The schemes of the core, in its detection order (legacy_demangler.core.model.SCHEMES).
SCHEMES = ("codewarrior", "borland", "delphi")
BORLAND_STYLES = ("auto", "borland", "delphi")  # core.options.BORLAND_STYLES
UNDERSCORE_MODES = ("auto", "strip", "keep")  # core.options.UNDERSCORE_MODES
#: Calling conventions a signature can name (core.model.CONVENTIONS); ``None`` when the name encodes none.
CONVENTIONS = ("cdecl", "stdcall", "fastcall", "msfastcall", "fortran", "interrupt")
#: Said wherever a name goes undemangled: the plugin removed these schemes (core.model.RETIRED_SCHEMES).
UNSUPPORTED_SCHEMES_NOTE = "Watcom C++ and GNU g++ 2.x names are not demangled"
#: core.reader.MAX_SYMBOL_LENGTH: the core refuses longer names.
MAX_SYMBOL_LENGTH = 16384
#: core.reader.MAX_OUTPUT_LENGTH: the longest demangled text; every component and parameter appears in it.
MAX_OUTPUT_LENGTH = 65536
#: More symbols than a model can relay in one call; far below the plugin's own 5,000,000-symbol cap.
MAX_SYMBOLS = 20_000
#: Longest supplied symbol name accepted.  Longer than MAX_SYMBOL_LENGTH is skipped, as the plugin skips it
#: (bn_adapter._raw_name), instead of failing the whole call over one huge (typically Itanium) name.
MAX_SUPPLIED_NAME_LENGTH = 1 << 20
#: Most characters of all supplied names together.  Bounds memory and the core's work: the core polls for
#: cancellation only every 256 names, and a crafted 16 KiB name can take it about a second.
MAX_TOTAL_NAME_CHARS = 4 << 20
#: Shares of the server's response size limit the proven class names and the page of results may fill; the
#: page is shortened (with next_offset) rather than failing the whole call with limit_exceeded.
CLASSES_BUDGET_SHARE = 0.2
PAGE_BUDGET_SHARE = 0.75
#: Share of the server's response size limit the interpretations of one demangle answer may fill together; a
#: result that does not fit its part is clipped (see _fit) rather than failing the call with limit_exceeded.
DEMANGLE_BUDGET_SHARE = 0.75
#: Fewest characters a clipped string keeps (with the "..." that marks the cut).
MIN_CLIPPED_CHARS = 64
#: Proven class names listed at most (the per-symbol results are the paginated list).
MAX_CLASSES = 1000
#: Names checked between cancellation checks of the adapter's own loops.
CHECK_INTERVAL = 1024
#: Prefixes the core never claims (core.detector.FOREIGN_PREFIXES): Binary Ninja demangles them itself.
FOREIGN_PREFIXES = ("_Z", "__Z", "?")
#: Suffix Binary Ninja appends to the short name of an import address table entry (bn_adapter.NAME_SUFFIXES);
#: the raw name never has it.
IAT_SUFFIX = "@IAT"

# ---------------------------------------------------------------------------
# schemas
# ---------------------------------------------------------------------------

_STR_OR_NULL = {"type": ["string", "null"]}
_HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}

#: What a name encodes about the symbol's type.  None of the supported schemes encodes a data symbol's type (only
#: the removed Watcom scheme did), so there is no variable type.
SIGNATURE_SCHEMA: Dict[str, Any] = {
    "type": ["object", "null"],
    "required": ["convention", "member", "owner", "this_cv", "scope", "hidden_arguments", "parameters", "result"],
    "properties": {
        "convention": {"enum": [None, *CONVENTIONS]},
        "member": {"type": ["boolean", "null"]},
        "owner": _STR_OR_NULL,
        "this_cv": _STR_OR_NULL,
        "scope": _STR_OR_NULL,
        "hidden_arguments": {"type": "boolean"},
        "parameters": {"type": "array", "maxItems": MAX_OUTPUT_LENGTH, "items": {"type": "string"}},
        "result": _STR_OR_NULL,
    },
}

RESULT_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "required": [
        "scheme", "scheme_title", "kind", "mangled", "full", "name", "components", "parameters", "separator",
        "evidence", "defines_class", "plausible_without_context", "signature",
    ],
    "properties": {
        "scheme": {"enum": list(SCHEMES)},
        "scheme_title": {"type": "string"},
        "kind": {"enum": ["function", "data", "special"]},
        "mangled": {"type": "string"},
        "full": {"type": "string"},
        "name": {"type": "string"},
        "components": {"type": "array", "maxItems": MAX_OUTPUT_LENGTH, "items": {"type": "string"}},
        "parameters": _STR_OR_NULL,
        "separator": {"type": "string"},
        "evidence": {"enum": [None, "delphi", "c++"]},
        "defines_class": _STR_OR_NULL,
        "plausible_without_context": {"type": "boolean"},
        "signature": SIGNATURE_SCHEMA,
    },
}

_OPTIONS_PROPERTIES: Dict[str, Dict[str, Any]] = {
    "schemes": {
        "type": "array",
        "items": {"enum": list(SCHEMES)},
        "minItems": 1,
        "maxItems": len(SCHEMES),
        "uniqueItems": True,
        "description": "Schemes to try (default: all of codewarrior, borland, delphi; Watcom C++ and GNU g++ 2.x "
        "are not supported). Turning off borland while delphi stays on writes every Borland-mangled name as a "
        "Delphi path, and the reverse.",
    },
    "borland_style": {
        "enum": list(BORLAND_STYLES),
        "default": "auto",
        "description": "How Borland-mangled names are written: auto (decided from the names), borland (C++ "
        "signatures, e.g. __fastcall Classes::TList::Add(void *)) or delphi (paths, e.g. "
        "Classes.TList.Add(Pointer)). Default auto.",
    },
    "leading_underscore": {
        "enum": list(UNDERSCORE_MODES),
        "default": "auto",
        "description": "Leading underscore of CodeWarrior names: auto (on platforms whose compilers add one -- "
        "windows-x86, dos-x86, efi-x86, mac-*/macos-*/ios-*/darwin-* -- read each name with and without one "
        "leading underscore and keep the likelier form, so unprefixed export-table names still read correctly), "
        "strip (do so on every platform) or keep (never remove it). Default auto.",
    },
    "mw_extensions": {
        "type": "boolean",
        "default": False,
        "description": "Decode the Metrowerks CodeWarrior extension type codes 1 (__int128) and 2 "
        "(__vec2x32float__). Default false.",
    },
}

_PLATFORM_DESCRIPTION = (
    "Binary Ninja platform name of the binary (for example windows-x86, linux-ppc32, mac-x86_64); with "
    "leading_underscore auto it decides whether CodeWarrior names are also read without one leading underscore."
)

DEMANGLE_DATA_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "required": ["input", "platform", "strip_underscore", "mangled", "chosen", "chosen_by", "candidates"],
    "properties": {
        "input": {"type": "string"},
        "platform": _STR_OR_NULL,
        "strip_underscore": {"type": "boolean"},
        "mangled": {"type": "boolean"},
        "chosen": {"anyOf": [RESULT_SCHEMA, {"type": "null"}]},
        "chosen_by": {"enum": [None, "only_interpretation", "detection_order", "likelier_rendering",
                               "borland_style"]},
        "candidates": {"type": "array", "maxItems": len(SCHEMES), "items": RESULT_SCHEMA},
    },
}

#: The family choices of the core's votes and preferences: only Borland names have competing renderings.
_FAMILY_CHOICE = {
    "type": "object",
    "required": ["borland"],
    "properties": {"borland": {"enum": [None, "borland", "delphi"]}},
}

SYMBOLS_DATA_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "required": [
        "platform", "strip_underscore", "symbols_supplied", "distinct_names", "skipped_names", "mangled_symbols",
        "by_scheme", "preferences", "voted", "proven_classes", "results",
    ],
    "properties": {
        "platform": _STR_OR_NULL,
        "strip_underscore": {"type": "boolean"},
        "symbols_supplied": {"type": "integer", "minimum": 0},
        "distinct_names": {"type": "integer", "minimum": 0},
        "skipped_names": {"type": "integer", "minimum": 0},
        "mangled_symbols": {"type": "integer", "minimum": 0},
        "by_scheme": {
            "type": "object",
            "required": list(SCHEMES),
            "properties": {scheme: {"type": "integer", "minimum": 0} for scheme in SCHEMES},
        },
        "preferences": _FAMILY_CHOICE,
        "voted": _FAMILY_CHOICE,
        "proven_classes": {
            "type": "object",
            "required": ["total", "items", "truncated"],
            "properties": {
                "total": {"type": "integer", "minimum": 0},
                "items": {"type": "array", "maxItems": MAX_CLASSES, "items": {"type": "string"}},
                "truncated": {"type": "boolean"},
            },
        },
        "results": {
            "type": "object",
            "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
            "properties": {
                "items": {
                    "type": "array",
                    "items": {
                        "allOf": [RESULT_SCHEMA],
                        "required": ["address"],
                        "properties": {"address": {"anyOf": [_HEX, {"type": "null"}]}},
                    },
                }
            },
        },
    },
}

ANALYSIS_SCHEMA = object_schema(
    {
        "symbols": {
            "type": "array",
            "maxItems": MAX_SYMBOLS,
            "description": "Every symbol of the binary as {name, address}: name is the RAW (mangled) symbol name "
            "as stored in the binary -- Binary Ninja's raw_name, never the demangled short or full name. From "
            "Binary Ninja: every row of bn_functions (query empty, all pages) as {name: row.name, address: "
            "row.start} -- its name is the raw name -- plus the rows of list_exports and list_imports. Supply all "
            "of them: the binary's names vote on how Borland-mangled names are written (C++ signatures or Delphi "
            "paths), C++Builder runtime names such as ___CPPdebugHook count as evidence even though they are not "
            "mangled, and Borland-mangled constructors, destructors and virtual tables prove which scopes are "
            "classes. At most "
            f"{MAX_TOTAL_NAME_CHARS} characters of names in all.",
            "items": object_schema(
                {
                    "name": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": MAX_SUPPLIED_NAME_LENGTH,
                        "description": "Raw (mangled) symbol name. Names longer than "
                        f"{MAX_SYMBOL_LENGTH} characters are skipped, as the plugin skips them.",
                    },
                    "address": address_schema("Address of the symbol (optional; used to label and sort results)."),
                },
                ["name"],
            ),
        },
        "platform": {
            "type": "string",
            "minLength": 1,
            "maxLength": 128,
            "description": _PLATFORM_DESCRIPTION + " From bn_binary_info (its platform field).",
        },
    },
    ["symbols"],
    description="The binary's symbol list obtained from Binary Ninja.",
)

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _modules(ctx: CallContext) -> Tuple[Any, Any, Any, Any]:
    """``(core, detector, reader, declarator)``, imported lazily at call time."""
    core = ctx.import_core(PLUGIN_ID, PACKAGE)
    detector = ctx.import_core(PLUGIN_ID, PACKAGE, "detector")
    reader = ctx.import_core(PLUGIN_ID, PACKAGE, "reader")
    declarator = ctx.import_core(PLUGIN_ID, PACKAGE, "declarator")
    return core, detector, reader, declarator


def _options(core: Any, args: Dict[str, Any], platform: Optional[str]) -> Any:
    """The core's ``Options`` for these arguments, with the underscore choice made for ``platform``."""
    options = core.Options(
        schemes=tuple(args.get("schemes") or SCHEMES),
        borland_style=args["borland_style"],
        leading_underscore=args["leading_underscore"],
        mw_extensions=args["mw_extensions"],
    )
    return options.for_platform(platform)


def _platform(value: Any) -> Optional[str]:
    """The platform argument without surrounding whitespace (``None`` when absent or blank).

    ``core.options.uses_leading_underscore`` compares the exact name, so ``"windows-x86 "`` would silently keep
    the underscores a ``windows-x86`` binary's names carry.
    """
    if not isinstance(value, str):
        return None
    return value.strip() or None


def _json_size(item: Any) -> int:
    """Bytes of ``item`` in the envelope's JSON form."""
    return len(json.dumps(item, ensure_ascii=False, separators=(",", ":")).encode("utf-8", "surrogatepass"))


def _text(value: Any) -> Optional[str]:
    return value if isinstance(value, str) and value else None


def _render(declarator: Any, type_: Any) -> Optional[str]:
    return None if type_ is None else declarator.render(type_)


def _signature(declarator: Any, signature: Any) -> Optional[Dict[str, Any]]:
    if signature is None:
        return None
    return {
        "convention": signature.convention,
        "member": signature.member,
        "owner": _text(signature.owner),
        "this_cv": _text(signature.this_cv),
        "scope": _text(signature.scope),
        "hidden_arguments": bool(signature.hidden_arguments),
        "parameters": [declarator.render(parameter) for parameter in signature.parameters],
        "result": _render(declarator, signature.result),
    }


def _result(detector: Any, declarator: Any, result: Any) -> Dict[str, Any]:
    """A curated ``Demangled``."""
    return {
        "scheme": result.scheme,
        "scheme_title": result.title,
        "kind": result.kind,
        "mangled": result.mangled,
        "full": result.full,
        "name": result.name,
        "components": list(result.components),
        "parameters": _text(result.parameters),
        "separator": result.separator,
        "evidence": _text(result.evidence),
        "defines_class": _text(result.defines_class),
        "plausible_without_context": bool(detector.plausible_for_automatic(result)),
        "signature": _signature(declarator, result.signature),
    }


#: String fields of a rendered result (and of its signature) that _fit may clip; the rest are short enums.
_CLIPPABLE = ("mangled", "full", "name", "parameters", "defines_class")
_CLIPPABLE_SIGNATURE = ("owner", "this_cv", "scope", "result")


def _clip_fields(mapping: Dict[str, Any], keys: Tuple[str, ...], cap: int) -> None:
    for key in keys:
        value = mapping.get(key)
        if isinstance(value, str) and len(value) > cap:
            mapping[key] = value[: cap - 3] + "..."


def _fit(item: Dict[str, Any], budget: int) -> bool:
    """Shrink a rendered result in place until its JSON fits within ``budget`` bytes; True when it was cut.

    A legal 16 KiB name can demangle to tens of kilobytes repeated across ``full``, ``parameters``,
    ``components`` and ``signature.parameters``.  The lists only repeat what ``name`` and ``full`` say, so they
    go first; then every long string is clipped to a shrinking length (ending in "...") until the result fits
    or reaches MIN_CLIPPED_CHARS.
    """
    if _json_size(item) <= budget:
        return False
    item["components"] = []
    signature = item.get("signature")
    if isinstance(signature, dict):
        signature["parameters"] = []
    strings = [item.get(key) for key in _CLIPPABLE]
    if isinstance(signature, dict):
        strings += [signature.get(key) for key in _CLIPPABLE_SIGNATURE]
    cap = max([len(value) for value in strings if isinstance(value, str)] + [MIN_CLIPPED_CHARS])
    while _json_size(item) > budget and cap > MIN_CLIPPED_CHARS:
        cap = max(MIN_CLIPPED_CHARS, cap // 2)
        _clip_fields(item, _CLIPPABLE, cap)
        if isinstance(signature, dict):
            _clip_fields(signature, _CLIPPABLE_SIGNATURE, cap)
    return True


def _families(mapping: Any) -> Dict[str, Optional[str]]:
    return {"borland": mapping.get("borland")}


def _underscore_note(args: Dict[str, Any], platform: Optional[str], names: Any, ctx: CallContext) -> None:
    """Warn when the underscore choice was made without a platform and matters for some name."""
    if platform is None and args["leading_underscore"] == "auto" and any(name.startswith("_") for name in names):
        ctx.warn(
            "no platform was given, so leading underscores of CodeWarrior names were kept; pass the platform (or "
            "leading_underscore strip) for 32-bit Windows/DOS and Mach-O binaries"
        )


# ---------------------------------------------------------------------------
# legacy-demangler.demangle
# ---------------------------------------------------------------------------


def _chosen_by(detector: Any, found: List[Any], chosen: Any, options: Any) -> str:
    if len(found) == 1:
        return "only_interpretation"
    family = detector.family_of(chosen.scheme)
    rivals = [item for item in found if detector.family_of(item.scheme) == family]
    if family == "borland" and len(rivals) > 1:
        # Borland and Delphi are two renderings of one mangling: the style setting decides, else the core
        # puts the likelier rendering first (core.delphi.looks_like_delphi).
        return "borland_style" if options.borland_style != "auto" else "likelier_rendering"
    # Only Borland names have competing renderings; a name two families accept goes to the first in the
    # core's detection order (core.detector.choose).
    return "detection_order"


def _not_mangled_note(core: Any, options: Any) -> str:
    titles = ", ".join(core.SCHEME_TITLES[scheme] for scheme in options.schemes)
    return f"the name is not mangled in any enabled scheme ({titles}); {UNSUPPORTED_SCHEMES_NOTE}"


def _demangle(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    core, detector, reader, declarator = _modules(ctx)
    text = args["name"].strip()  # as the plugin's Look Up Mangled Name command does
    try:
        reader.check_symbol(text)
    except core.ParseError as exc:
        raise InputError(f"the name is not a raw symbol name: {exc}") from None
    platform = _platform(args.get("platform"))
    options = _options(core, args, platform)
    found = list(core.candidates_for(text, options))
    chosen = core.choose(found, options.static_preferences())
    warnings: List[str] = []
    _underscore_note(args, platform, (text,), ctx)
    if chosen is None:
        if text.startswith(FOREIGN_PREFIXES):
            warnings.append(
                "Itanium (_Z) and Microsoft (?) names are left to Binary Ninja's own demangler; this tool never "
                "claims them"
            )
        else:
            warnings.append(_not_mangled_note(core, options))
        chosen_by = None
    else:
        chosen_by = _chosen_by(detector, found, chosen, options)
        found = [chosen] + [item for item in found if item is not chosen]
        if not detector.plausible_for_automatic(chosen):
            warnings.append(
                "without the rest of the binary this may be a plain C identifier that merely looks mangled; the "
                "plugin's automatic demangler would not claim it (demangle_symbols decides with binary context)"
            )
    rendered = None if chosen is None else _result(detector, declarator, chosen)
    candidates = [_result(detector, declarator, item) for item in found]
    results = candidates if rendered is None else [rendered] + candidates
    if results:
        # The chosen interpretation is listed twice (chosen and candidates[0]); every result gets an equal part.
        total = int(ctx.config.limits().max_response_bytes * DEMANGLE_BUDGET_SHARE) - _json_size(text)
        budget = max(total // len(results), 1)
        clipped = [_fit(item, budget) for item in results]
        if any(clipped):
            ctx.mark_truncated(
                "the demangled results were shortened to stay within the server's response size limit: their "
                "components and signature parameter lists were dropped and long strings end in '...'"
            )
    return ToolResult(
        {
            "input": text,
            "platform": platform,
            "strip_underscore": bool(options.strip_underscore),
            "mangled": chosen is not None,
            "chosen": rendered,
            "chosen_by": chosen_by,
            "candidates": candidates,
        },
        warnings=warnings,
    )


# ---------------------------------------------------------------------------
# legacy-demangler.demangle_symbols
# ---------------------------------------------------------------------------


def _classes(ctx: CallContext, classes: List[str]) -> Dict[str, Any]:
    """The proven class names: at most MAX_CLASSES, and within a share of the response size limit."""
    budget = int(ctx.config.limits().max_response_bytes * CLASSES_BUDGET_SHARE)
    items: List[str] = []
    used = 0
    for name in classes[:MAX_CLASSES]:
        used += _json_size(name) + 1
        if used > budget:
            break
        items.append(name)
    if len(items) < len(classes):
        ctx.mark_truncated(f"only the first {len(items)} of {len(classes)} proven class names are listed")
    return {"total": len(classes), "items": items, "truncated": len(items) < len(classes)}


def _page_rows(
    ctx: CallContext,
    detector: Any,
    declarator: Any,
    rows: List[Tuple[Optional[int], Any]],
    args: Dict[str, Any],
    budget: int,
) -> Dict[str, Any]:
    """One page of results, rendered only for the page and shortened to stay within ``budget`` bytes.

    A shortened page keeps its requested ``limit`` and reports the next page in ``next_offset``; it always holds
    at least one item, clipped (see _fit) when it alone exceeds ``budget``.  Without this a page of long names,
    or one very long name, fails as a whole with ``limit_exceeded``.
    """
    offset = args["offset"]
    page = ctx.page(rows, offset, args["limit"])
    items: List[Dict[str, Any]] = []
    used = 0
    for address, result in page["items"]:
        item = {"address": None if address is None else hex_address(address)}
        item.update(_result(detector, declarator, result))
        if not items and _fit(item, budget - 1):
            ctx.mark_truncated(
                f"the result at offset {offset} ({item['address'] or 'no address'}) was shortened to stay within the "
                "server's response size limit: its components and signature parameter lists were dropped and long "
                "strings end in '...'"
            )
        used += _json_size(item) + 1
        if used > budget and items:
            end = offset + len(items)
            page.update(returned=len(items), truncated=True, next_offset=end)
            ctx.mark_truncated(
                f"the page was shortened to {len(items)} symbol(s) to stay within the server's response size limit; "
                f"call again with offset={end} for the next symbols"
            )
            break
        items.append(item)
    page["items"] = items
    return page


def _demangle_symbols(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core, detector, reader, declarator = _modules(ctx)
    analysis = args["analysis"]
    platform = _platform(analysis.get("platform"))
    symbols: List[Tuple[Optional[int], str]] = []
    skipped = set()
    overlong = set()
    total_chars = 0
    for index, item in enumerate(analysis["symbols"]):
        if index % CHECK_INTERVAL == 0:
            ctx.check()
        address = item.get("address")
        parsed = None if address is None else parse_address(address, f"analysis.symbols[{index}].address")
        name = item["name"]
        total_chars += len(name)
        if total_chars > MAX_TOTAL_NAME_CHARS:
            raise LimitExceededError(
                f"the supplied symbol names hold more than {MAX_TOTAL_NAME_CHARS} characters; leave out Itanium (_Z) "
                "and Microsoft (?) names, which this tool never claims",
                details={"max_total_name_chars": MAX_TOTAL_NAME_CHARS},
            )
        if len(name) > MAX_SYMBOL_LENGTH:
            # The plugin never looks at such a symbol (bn_adapter._raw_name): it neither votes nor is demangled.
            overlong.add(name)
            continue
        try:
            reader.check_symbol(name)
        except core.ParseError:
            skipped.add(name)
        symbols.append((parsed, name))
    options = _options(core, args, platform)
    try:
        plan = core.resolve([name for _, name in symbols], options, None, ctx.should_stop)
    except core.Cancelled:
        ctx.check()  # raises the precise error: timeout or cancelled
        raise
    rows: List[Tuple[Tuple[int, int, str], Tuple[Optional[int], Any]]] = []
    seen = set()
    by_scheme = {scheme: 0 for scheme in SCHEMES}
    for index, (address, name) in enumerate(symbols):
        if index % CHECK_INTERVAL == 0:
            ctx.check()
        result = plan.results.get(name)
        if result is None or (address, name) in seen:
            continue
        seen.add((address, name))
        by_scheme[result.scheme] += 1
        key = (0, 0, name) if address is None else (1, address, name)
        rows.append((key, (address, result)))
    rows.sort(key=lambda entry: entry[0])
    classes = _classes(ctx, sorted(plan.classes))
    _underscore_note(args, platform, (name for _, name in symbols), ctx)
    if not symbols and not overlong:
        ctx.warn("no symbols were supplied; pass every symbol of the binary from Binary Ninja")
    elif not rows:
        ctx.warn(
            "no legacy-mangled name was found in the supplied symbols (Itanium _Z and Microsoft ? names are left "
            f"to Binary Ninja's own demangler, and {UNSUPPORTED_SCHEMES_NOTE}); symbols missing from the supplied "
            "data are not covered"
        )
    if skipped:
        ctx.warn(
            f"{len(skipped)} distinct supplied name(s) contain characters no mangled name has (spaces, non-ASCII "
            "or control characters) and were skipped; that is expected for names from debug information (PDB), "
            "but demangled names supplied instead of raw ones would be missed the same way"
        )
    suffixed = {name for _, name in symbols if name.endswith(IAT_SUFFIX) and name not in plan.results}
    if suffixed:
        ctx.warn(
            f"{len(suffixed)} distinct supplied name(s) end in {IAT_SUFFIX}, the suffix Binary Ninja adds to the short "
            "names of import address table entries; supply the raw name (without the suffix) for them to be demangled"
        )
    if overlong:
        ctx.warn(
            f"{len(overlong)} distinct supplied name(s) are longer than {MAX_SYMBOL_LENGTH} characters and were "
            "skipped, as the plugin skips them"
        )
    budget = int(ctx.config.limits().max_response_bytes * PAGE_BUDGET_SHARE) - _json_size(classes)
    return {
        "platform": platform,
        "strip_underscore": bool(options.strip_underscore),
        "symbols_supplied": len(analysis["symbols"]),
        "distinct_names": plan.examined,
        "skipped_names": len(skipped) + len(overlong),
        "mangled_symbols": len(rows),
        "by_scheme": by_scheme,
        "preferences": _families(plan.preferences),
        "voted": _families(plan.voted),
        "proven_classes": classes,
        "results": _page_rows(ctx, detector, declarator, [row for _, row in rows], args, max(budget, 1)),
    }


# ---------------------------------------------------------------------------
# tools
# ---------------------------------------------------------------------------

TOOLS = [
    define_tool(
        name="legacy-demangler.demangle",
        title="Demangle a legacy C++ symbol name",
        description=(
            "Demangle one Borland C++, Delphi or Metrowerks CodeWarrior symbol name. Watcom C++ and GNU g++ 2.x "
            "names are not supported (the plugin removed those schemes); a g++ 2.x name that is also valid "
            "CodeWarrior is read as CodeWarrior. Returns every interpretation the enabled schemes accept and the "
            "one chosen without binary context (with why), each with the full text, qualified name, components, "
            "parameter list, kind, and the signature the name encodes (calling convention, this pointer, "
            "parameter and return types). Itanium (_Z) and Microsoft (?) names are never claimed. For a whole "
            "binary use legacy-demangler.demangle_symbols, which writes Borland-mangled names consistently."
        ),
        requirement=NONE,
        input_schema=object_schema(
            dict(
                {
                    "name": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": MAX_SYMBOL_LENGTH,
                        "description": "The raw mangled name, e.g. @Classes@TList@Add$qqrpv (Borland/Delphi), "
                        "__dt__6CActorFv or bar__3fooFi (CodeWarrior). Surrounding whitespace is ignored.",
                    },
                    "platform": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 128,
                        "description": _PLATFORM_DESCRIPTION + " Optional.",
                    },
                },
                **_OPTIONS_PROPERTIES,
            ),
            ["name"],
        ),
        impl=_demangle,
        data_schema=DEMANGLE_DATA_SCHEMA,
    ),
    define_tool(
        name="legacy-demangler.demangle_symbols",
        title="Demangle the legacy symbol names of a binary",
        description=(
            "Demangle every legacy-mangled name (Borland C++, Delphi, Metrowerks CodeWarrior) among the symbols "
            "of one binary -- a dry run of the plugin's Demangle All Symbols. Watcom C++ and GNU g++ 2.x names "
            "are not supported (the plugin removed those schemes). Borland-mangled names, which read both as C++ "
            "signatures and as Delphi paths, are written the way the binary's names vote, and Delphi routines of "
            "classes other names prove get a hidden Self. Returns the vote and effective preference, counts per "
            "scheme, the proven class names, and a page of per-symbol results (address, full text, qualified "
            "name, signature)."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["bn_functions", "list_exports", "list_imports", "bn_binary_info"],
        input_schema=object_schema(
            dict(
                {"analysis": ANALYSIS_SCHEMA},
                **_OPTIONS_PROPERTIES,
                offset=offset_schema("Index of the first demangled symbol to return."),
                limit=limit_schema(100, 1000, "Most demangled symbols to return (default 100)."),
            ),
            ["analysis"],
        ),
        impl=_demangle_symbols,
        data_schema=SYMBOLS_DATA_SCHEMA,
    ),
]
