"""Adapter for the btf-import plugin (BTF Type Import): one raw_bytes tool.

The plugin reads Linux BPF Type Format (BTF) from a .BTF section, the
__start_BTF/__stop_BTF range, raw BTF, or a gzip/xz/tar archive (BTFHub), then
plans the struct, union, enum and typedef definitions, function prototypes and
DATASEC variables to apply to the open view.  Its pure core does no file I/O:
``core.locate.from_bytes(data)`` finds and reads the BTF of a blob, an ELF file
or an archive; ``core.locate.load(input, base_data=...)`` parses it (relocating
a split kernel-module blob onto the kernel's BTF when a base is supplied); and
``core.plan.build_plan(btf, ...)`` turns the parsed model into an import plan.

So the single tool here is ``raw_bytes``: it reads the main file through the
secure loader as ``ctx.binary``, optionally reads a second ``base_path`` file
(the kernel's vmlinux/BTF for a split module) through ``ctx.load``, and returns
the parsed BTF header, the per-kind statistics and the whole import plan as
JSON.  Everything that needs a live Binary Ninja session (defining the types,
setting prototypes, typing the view's variables, mapping DATASEC variables to
addresses, searching the open view's bytes for BTF, the ownership state) is
left out: nothing here mutates a view or derives analysis from it.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..errors import AnalysisError, InputError, LimitExceededError, UnsupportedBinaryError
from .base import (
    PATH_SCHEMA,
    RAW_BYTES,
    CallContext,
    define_tool,
    limit_schema,
    object_schema,
    offset_schema,
)

PLUGIN_ID = "btf-import"
PACKAGE = "btf_import"

#: btf_import.core.model.KIND_NAMES: the BTF kinds 0 to 22 in the output form the stats table uses.
KIND_NAMES = ("UNKN", "INT", "PTR", "ARRAY", "STRUCT", "UNION", "ENUM", "FWD", "TYPEDEF", "VOLATILE", "CONST",
              "RESTRICT", "FUNC", "FUNC_PROTO", "VAR", "DATASEC", "FLOAT", "DECL_TAG", "TYPE_TAG", "ENUM64",
              "LOC_PARAM", "LOC_PROTO", "LOCSEC")
#: How the import treats each kind 0 to 22 (mirrors btf_import.core.report.KIND_FATE; descriptive text only).
KIND_USE = ("ignored", "base types", "pointers", "arrays", "defined", "defined", "defined", "named references",
            "defined", "qualifiers", "qualifiers", "dropped", "prototypes", "function types", "variables",
            "variables", "base types", "counted only", "counted only (dropped)", "defined", "counted only",
            "counted only", "counted only")
#: The four C type namespaces a definition falls into (btf_import.core.plan type_counts classes).
TYPE_CLASSES = ("struct", "union", "enum", "typedef")
#: btf_import.core.plan.build_plan pointer-size sources.
PTR_SIZE_SOURCES = ("BTF long int", "view", "default")
#: btf_import.core.plan skip "what" labels (register labels plus prototype and variable).
SKIP_WHAT = ("struct", "union", "enum", "typedef", "prototype", "variable")
#: btf_import.core.model.LINKAGE_NAMES (a corrupt FUNC/VAR linkage is shown as its number).
LINKAGE_NAMES = ("static", "global", "extern")

#: Most items of a plan list returned in one call (the complete count is in the matching *_total field);
#: the type list is paged instead.  Keeps one response well under the server's size limit.
MAX_LIST = 1000
#: Most TYPE_TAG rows returned (kernels use a handful).
MAX_TYPE_TAGS = 256
#: Most BTF parse/plan warnings carried in data.warnings.
MAX_WARNINGS = 200

# ---------------------------------------------------------------------------
# schemas
# ---------------------------------------------------------------------------

NULLABLE_INT = {"type": ["integer", "null"], "minimum": 0}
PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
    "properties": {
        "total": {"type": "integer", "minimum": 0, "description": "Total type definitions before paging."},
        "offset": {"type": "integer", "minimum": 0, "description": "Index of the first item on this page."},
        "limit": {"type": "integer", "minimum": 0, "description": "Requested page size."},
        "returned": {"type": "integer", "minimum": 0, "description": "Items on this page."},
        "truncated": {"type": "boolean", "description": "True when items before or after this page exist."},
        "next_offset": {"type": ["integer", "null"], "minimum": 0,
                        "description": "Offset of the next page, or null when this is the last one."},
    },
}
HEADER = {
    "type": "object",
    "required": ["big_endian", "hdr_len", "type_len", "str_len", "layout_len", "types", "first_id", "last_id",
                 "base_types"],
    "properties": {
        "big_endian": {"type": "boolean", "description": "True when the target stores multi-byte values big-endian."},
        "hdr_len": {"type": "integer", "minimum": 0,
                    "description": "Bytes of the BTF header (24 for the v1 header, 32 with the Linux 7.4 layout "
                    "section field)."},
        "type_len": {"type": "integer", "minimum": 0, "description": "Bytes of the type section."},
        "str_len": {"type": "integer", "minimum": 0, "description": "Bytes of the string section."},
        "layout_len": {"type": "integer", "minimum": 0,
                       "description": "Bytes of the layout section (0 when the blob has none); it holds one 4-byte "
                       "entry per kind."},
        "types": {"type": "integer", "minimum": 0, "description": "Number of types in this blob (void, id 0, not "
                  "counted)."},
        "first_id": {"type": "integer", "minimum": 0, "description": "Type id of this blob's first type (1 for a "
                     "standalone blob; past the base's last id for a split blob)."},
        "last_id": {"type": "integer", "minimum": 0, "description": "Type id of this blob's last type (first_id - 1 "
                    "when the blob is empty)."},
        "base_types": dict(NULLABLE_INT, description="Number of types in the base this split blob extends; null when "
                           "the blob is standalone."),
    },
}
KIND_ROW = {
    "type": "object",
    "required": ["kind", "count", "use"],
    "properties": {
        "kind": {"enum": list(KIND_NAMES), "description": "BTF kind name (INT, PTR, STRUCT, FUNC, DATASEC, ...)."},
        "count": {"type": "integer", "minimum": 1, "description": "Types of this kind in the blob (base chain "
                  "included)."},
        "use": {"type": "string", "description": "How the import treats this kind (defined, pointers, prototypes, "
                "variables, counted only, ...)."},
    },
}
UNKNOWN_KIND_ROW = {
    "type": "object",
    "required": ["kind", "count"],
    "properties": {
        "kind": {"type": "integer", "minimum": 23, "description": "A BTF kind number this reader does not know (it "
                 "was sized through the layout section and counted, not decoded)."},
        "count": {"type": "integer", "minimum": 1, "description": "Records of this unknown kind."},
    },
}
STATS = {
    "type": "object",
    "required": ["bitfields", "locsec_sites", "decl_tags", "type_tags"],
    "properties": {
        "bitfields": {"type": "integer", "minimum": 0,
                      "description": "Struct/union members that are bitfields (kflag-encoded or legacy INT "
                      "bitfields)."},
        "locsec_sites": {"type": "integer", "minimum": 0, "description": "Inline sites listed by LOCSEC records "
                         "(counted only)."},
        "decl_tags": {"type": "integer", "minimum": 0, "description": "DECL_TAG records (counted only)."},
        "type_tags": {
            "type": "array",
            "maxItems": MAX_TYPE_TAGS,
            "description": "TYPE_TAG records by tag text (user, rcu, percpu, ...); dropped, not applied.",
            "items": {
                "type": "object",
                "required": ["tag", "count"],
                "properties": {
                    "tag": {"type": "string", "description": "The TYPE_TAG text."},
                    "count": {"type": "integer", "minimum": 0, "description": "Records carrying this tag."},
                },
            },
        },
    },
}
TYPE_ROW = {
    "type": "object",
    "required": ["name", "class"],
    "properties": {
        "name": {"type": "string", "description": "The name Binary Ninja would define the type under (renamed when "
                 "it clashed; see the renamed list)."},
        "class": {"enum": list(TYPE_CLASSES),
                  "description": "Which C namespace the definition is in: struct, union, enum or typedef."},
    },
}
FUNC_ROW = {
    "type": "object",
    "required": ["name", "linkage", "varargs"],
    "properties": {
        "name": {"type": "string", "description": "Function name (the BTF FUNC name, a valid C identifier)."},
        "linkage": {"type": "string", "description": "BTF FUNC linkage: static, global, extern, or the raw number "
                    "for an out-of-range value."},
        "varargs": {"type": "boolean", "description": "True when the prototype ends in a variadic (...) parameter."},
    },
}
VAR_ROW = {
    "type": "object",
    "required": ["name", "section", "offset", "size", "type", "linkage"],
    "properties": {
        "name": {"type": "string", "description": "Variable name."},
        "section": {"type": "string", "description": "DATASEC name the variable belongs to (.data, .bss, "
                    ".data..percpu, ...)."},
        "offset": dict(NULLABLE_INT, description="Byte offset of the variable in its section; null when the DATASEC "
                       "records no offsets (an eBPF object before loading)."),
        "size": {"type": "integer", "minimum": 0, "description": "Size of the variable in bytes."},
        "type": {"type": "string", "description": "A short C-like spelling of the variable's type (for example "
                 "int32_t, struct task_struct* or enum color)."},
        "linkage": {"type": "string", "description": "BTF VAR linkage: static, global, or the raw number for an "
                    "out-of-range value."},
    },
}
RENAMED_ROW = {
    "type": "object",
    "required": ["kind", "btf_name", "binary_ninja_name"],
    "properties": {
        "kind": {"enum": list(TYPE_CLASSES), "description": "What was renamed: struct, union, enum or typedef."},
        "btf_name": {"type": "string", "description": "The name in the BTF."},
        "binary_ninja_name": {"type": "string", "description": "The clash-free name the import would use instead."},
    },
}
SKIPPED_ROW = {
    "type": "object",
    "required": ["what", "name", "why"],
    "properties": {
        "what": {"enum": list(SKIP_WHAT),
                 "description": "What was left out: a struct, union, enum, typedef, prototype or variable."},
        "name": {"type": "string", "description": "Its BTF name (or #id when it has none)."},
        "why": {"type": "string", "description": "Why it was left out (no free name, unnamed FUNC, extern, ...)."},
    },
}
NAME_LIST = {"type": "array", "maxItems": MAX_LIST, "items": {"type": "string"}}

DATA_SCHEMA = {
    "type": "object",
    "required": [
        "origin", "split", "header", "kinds", "unknown_kinds", "stats", "ptr_size", "ptr_size_source",
        "type_counts", "types", "prototypes", "prototypes_total", "variables", "variables_total", "externs",
        "externs_total", "ambiguous", "ambiguous_total", "named_only", "named_only_total", "renamed",
        "renamed_total", "skipped", "skipped_total", "warnings",
    ],
    "properties": {
        "origin": {"type": "string", "description": "Where the BTF came from (raw BTF data, an ELF .BTF section with "
                   "its distilled base, an xz/gzip/tar archive member, ...)."},
        "split": {"type": "boolean", "description": "True when this is split BTF (a kernel module's) parsed on top "
                  "of a base blob."},
        "header": HEADER,
        "kinds": {"type": "array", "maxItems": len(KIND_NAMES), "items": KIND_ROW,
                  "description": "One row per BTF kind present (count greater than 0), with how the import treats "
                  "it; the full count across the base chain and this blob."},
        "unknown_kinds": {"type": "array", "maxItems": 256, "items": UNKNOWN_KIND_ROW,
                          "description": "Kinds this reader does not know (23 and above), sized through the layout "
                          "section and counted only."},
        "stats": STATS,
        "ptr_size": {"enum": [2, 4, 8], "description": "Pointer size in bytes the plan used (2, 4 or 8)."},
        "ptr_size_source": {"enum": list(PTR_SIZE_SOURCES),
                            "description": "Where the pointer size came from: 'BTF long int' (the size of the BTF's "
                            "long int), 'view' (the ptr_size_hint argument) or 'default' (8, nothing decided)."},
        "type_counts": {
            "type": "array",
            "maxItems": len(TYPE_CLASSES),
            "description": "The number of planned definitions in each C namespace, one row per class.",
            "items": {
                "type": "object",
                "required": ["class", "count"],
                "properties": {
                    "class": {"enum": list(TYPE_CLASSES), "description": "struct, union, enum or typedef."},
                    "count": {"type": "integer", "minimum": 0, "description": "Planned definitions of this class."},
                },
            },
        },
        "types": dict(PAGE, description="The planned type definitions as (name, class), paged.",
                      properties=dict(PAGE["properties"], items={"type": "array", "items": TYPE_ROW})),
        "prototypes": {"type": "array", "maxItems": MAX_LIST, "items": FUNC_ROW,
                       "description": f"Function prototypes to apply by matching name (at most {MAX_LIST}; "
                       "prototypes_total is the complete count)."},
        "prototypes_total": {"type": "integer", "minimum": 0, "description": "Total prototypes planned."},
        "variables": {"type": "array", "maxItems": MAX_LIST, "items": VAR_ROW,
                      "description": f"DATASEC variables to type (at most {MAX_LIST}; variables_total is the "
                      "complete count)."},
        "variables_total": {"type": "integer", "minimum": 0, "description": "Total variables planned."},
        "externs": {"type": "array", "maxItems": MAX_LIST, "items": FUNC_ROW,
                    "description": "Imported kernel-function prototypes a split module's view would type by name. "
                    "Always empty here: that needs the open view's imported-symbol names, which only a live Binary "
                    "Ninja session has."},
        "externs_total": {"type": "integer", "minimum": 0, "description": "Total imported-function prototypes "
                          "planned (always 0 here)."},
        "ambiguous": dict(NAME_LIST, description=f"Function names dropped because several BTF prototypes with that "
                          f"name disagree (at most {MAX_LIST}; ambiguous_total is the complete count)."),
        "ambiguous_total": {"type": "integer", "minimum": 0, "description": "Total ambiguous function names."},
        "named_only": dict(NAME_LIST, description="Names of kernel types a split module references but that are only "
                           "declared by name (a distilled base's size-only shells), not defined. For a standalone "
                           "blob this lists the same size-only shells if any."),
        "named_only_total": {"type": "integer", "minimum": 0, "description": "Total named-only types."},
        "renamed": {"type": "array", "maxItems": MAX_LIST, "items": RENAMED_ROW,
                    "description": f"Types whose BTF name clashed and were given a free name (at most {MAX_LIST}; "
                    "renamed_total is the complete count)."},
        "renamed_total": {"type": "integer", "minimum": 0, "description": "Total renamed types."},
        "skipped": {"type": "array", "maxItems": MAX_LIST, "items": SKIPPED_ROW,
                    "description": f"Types, prototypes and variables left out, each with a reason (at most "
                    f"{MAX_LIST}; skipped_total is the complete count)."},
        "skipped_total": {"type": "integer", "minimum": 0, "description": "Total items skipped."},
        "warnings": {"type": "array", "maxItems": MAX_WARNINGS + 1, "items": {"type": "string"},
                     "description": "Warnings from parsing the BTF and planning the import (degraded types, a base "
                     "that could not be used, caps hit, ...)."},
    },
}

# ---------------------------------------------------------------------------
# core access and helpers
# ---------------------------------------------------------------------------


class _Core:
    """The core modules a call uses, imported lazily through the contract (never at module import time)."""

    def __init__(self, ctx: CallContext) -> None:
        self.locate = ctx.import_core(PLUGIN_ID, PACKAGE, "locate")
        self.plan = ctx.import_core(PLUGIN_ID, PACKAGE, "plan")
        self.model = ctx.import_core(PLUGIN_ID, PACKAGE, "model")
        self.errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")


def _linkage(core: _Core, value: Any) -> str:
    return LINKAGE_NAMES[value] if isinstance(value, int) and 0 <= value < len(LINKAGE_NAMES) else str(value)


def _class_of(core: _Core, definition: Any) -> str:
    if isinstance(definition, core.plan.StructDef):
        return "union" if definition.union else "struct"
    if isinstance(definition, core.plan.EnumDef):
        return "enum"
    return "typedef"


def _capped(ctx: CallContext, items: Sequence[Any], what: str) -> Tuple[List[Any], int]:
    """The first :data:`MAX_LIST` of ``items`` and the complete count; marks the data truncated when it cuts."""
    total = len(items)
    if total > MAX_LIST:
        ctx.mark_truncated(f"only the first {MAX_LIST} of {total} {what} are listed")
    return list(items[:MAX_LIST]), total


def _header(btf: Any) -> Dict[str, Any]:
    h = btf.header
    return {
        "big_endian": bool(h.big_endian),
        "hdr_len": h.hdr_len,
        "type_len": h.type_len,
        "str_len": h.str_len,
        "layout_len": h.layout_len,
        "types": btf.count,
        "first_id": btf.first_id,
        "last_id": btf.last_id,
        "base_types": btf.base.count if btf.base is not None else None,
    }


def _kinds(core: _Core, btf: Any) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    stats = btf.stats
    rows = []
    for kind in range(1, core.model.NR_KINDS):
        count = stats.count(kind)
        if count:
            rows.append({"kind": KIND_NAMES[kind], "count": count,
                         "use": KIND_USE[kind] if kind < len(KIND_USE) else "counted only"})
    unknown = [{"kind": kind, "count": count} for kind, count in stats.unknown]
    return rows, unknown


# ---------------------------------------------------------------------------
# the tool
# ---------------------------------------------------------------------------


def _parse_btf(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    binary = ctx.binary  # loaded by the contract from args["path"]
    if binary.size == 0:
        raise UnsupportedBinaryError(f"{binary.name} is empty: there is no BTF to read")
    limit = min(core.model.MAX_DECOMPRESSED, ctx.config.max_file_bytes)

    try:
        inp = core.locate.from_bytes(binary.data, limit, ctx.should_stop)
    except core.errors.AnalysisCancelled:
        ctx.check()
        raise
    except core.errors.LimitError as exc:
        raise LimitExceededError(f"{binary.name}: {exc}") from None
    except core.errors.ParseError as exc:
        raise UnsupportedBinaryError(
            f"{binary.name} has no BTF to read: {exc} (give a .BTF ELF, raw BTF, or a gzip/xz/tar archive)"
        ) from None

    # from_bytes only reads the blob out of its container; the header and sections are checked here, by
    # needs_base (which surveys the blob) and load, so a malformed blob surfaces as a ParseError at this point.
    notes: List[str] = []
    base_data: Optional[bytes] = None
    try:
        needs_base = core.locate.needs_base(inp, ctx.should_stop)
        if args.get("base_path") is not None:
            base_data = ctx.load(args["base_path"]).data
            if not needs_base and inp.base is None:
                ctx.warn("base_path was ignored: the BTF at path is not split BTF, so it needs no base")
        elif needs_base:
            raise InputError(
                f"{binary.name} is split BTF (a kernel module's); pass base_path with the kernel's BTF (its "
                "vmlinux or .BTF) so the kernel types can be resolved"
            )
        btf = core.locate.load(inp, base_data, ctx.should_stop, notes)
    except core.errors.AnalysisCancelled:
        ctx.check()
        raise
    except core.errors.LimitError as exc:
        raise LimitExceededError(f"{binary.name}: {exc}") from None
    except core.errors.ParseError as exc:
        message = str(exc)
        if base_data is not None and "base" in message:
            raise InputError(f"the base_path file does not fit {binary.name}: {message}") from None
        raise AnalysisError(f"the BTF of {binary.name} is malformed: {message}") from None

    try:
        plan = core.plan.build_plan(
            btf,
            ptr_size_hint=args.get("ptr_size_hint"),
            split_only=args["split_only"],
            should_cancel=ctx.should_stop,
            arch_hint=args.get("arch_hint", ""),
        )
    except core.errors.AnalysisCancelled:
        ctx.check()
        raise

    describe = core.plan.describe
    type_rows = [{"name": name, "class": _class_of(core, definition)} for name, definition in plan.types]
    protos, protos_total = _capped(ctx, plan.prototypes, "prototypes")
    variables, variables_total = _capped(ctx, plan.variables, "variables")
    externs, externs_total = _capped(ctx, plan.externs, "imported functions")
    ambiguous, ambiguous_total = _capped(ctx, plan.ambiguous, "ambiguous names")
    named_only, named_only_total = _capped(ctx, plan.named_only, "named-only types")
    renamed, renamed_total = _capped(ctx, plan.renamed, "renamed types")
    skipped, skipped_total = _capped(ctx, plan.skipped, "skipped items")
    kinds, unknown_kinds = _kinds(core, btf)

    warnings = list(notes) + list(plan.warnings)
    if len(warnings) > MAX_WARNINGS:
        ctx.warn(f"{len(warnings) - MAX_WARNINGS} more BTF warnings are not listed")
        warnings = warnings[:MAX_WARNINGS]

    return {
        "origin": inp.origin,
        "split": bool(btf.split),
        "header": _header(btf),
        "kinds": kinds,
        "unknown_kinds": unknown_kinds,
        "stats": {
            "bitfields": btf.stats.bitfields,
            "locsec_sites": btf.stats.locsec_sites,
            "decl_tags": btf.stats.decl_tags,
            "type_tags": [{"tag": tag, "count": count} for tag, count in btf.stats.type_tags[:MAX_TYPE_TAGS]],
        },
        "ptr_size": plan.ptr_size,
        "ptr_size_source": plan.ptr_size_source,
        "type_counts": [{"class": cls, "count": count} for cls, count in plan.type_counts],
        "types": ctx.page(type_rows, args["offset"], args["limit"]),
        "prototypes": [{"name": d.name, "linkage": _linkage(core, d.linkage), "varargs": bool(d.varargs)}
                       for d in protos],
        "prototypes_total": protos_total,
        "variables": [{"name": v.name, "section": v.section, "offset": v.offset, "size": v.size,
                       "type": describe(v.type), "linkage": _linkage(core, v.linkage)} for v in variables],
        "variables_total": variables_total,
        "externs": [{"name": d.name, "linkage": _linkage(core, d.linkage), "varargs": bool(d.varargs)}
                    for d in externs],
        "externs_total": externs_total,
        "ambiguous": list(ambiguous),
        "ambiguous_total": ambiguous_total,
        "named_only": list(named_only),
        "named_only_total": named_only_total,
        "renamed": [{"kind": kind, "btf_name": old, "binary_ninja_name": new} for kind, old, new in renamed],
        "renamed_total": renamed_total,
        "skipped": [{"what": what, "name": name, "why": why} for what, name, why in skipped],
        "skipped_total": skipped_total,
        "warnings": warnings,
    }


TOOLS = [
    define_tool(
        name="btf-import.parse_btf",
        title="Parse Linux BTF and plan the type import",
        description=(
            "Read the Linux BTF (BPF Type Format) of a file and return the import plan, without Binary Ninja. The "
            "file may be raw BTF, an ELF with a .BTF section (and .BTF.base for a kernel module), or a gzip, xz or "
            "tar archive such as a BTFHub bundle. For a split kernel-module blob pass base_path with the kernel's "
            "BTF (vmlinux or .BTF) to resolve the kernel types it uses. Returns the BTF header, per-kind counts, "
            "and the plan: the struct/union/enum/typedef definitions (name and class, paged), the function "
            "prototypes, the DATASEC variables with their section, offset, size and type, plus what was renamed, "
            "skipped or referenced by name only, and the inferred pointer size. Addresses are not involved: BTF "
            "uses type ids and section offsets, all returned as integers. Applying the plan to a view needs Binary "
            "Ninja and is not part of this tool."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA, description=PATH_SCHEMA["description"] + " The file holding the BTF (raw "
                             "BTF, an ELF with a .BTF section, or a gzip/xz/tar archive)."),
                "base_path": dict(PATH_SCHEMA, description="Optional second file: the kernel's BTF (vmlinux or a "
                                  ".BTF blob) used as the base for a split kernel-module blob, so the kernel types "
                                  "it references can be resolved. Ignored when the BTF at path is not split."),
                "ptr_size_hint": {"enum": [2, 4, 8],
                                  "description": "Pointer size of the target in bytes (2, 4 or 8), used only when "
                                  "the BTF has no 'long int' to infer it from; default: inferred, else 8."},
                "arch_hint": {"type": "string", "maxLength": 64, "pattern": "^[A-Za-z0-9_.-]*$",
                              "description": "The target architecture name (for example x86 or x86_64). 32-bit x86 "
                              "aligns 8-byte scalars to 4 as the i386 ABI does; other values have no effect."},
                "split_only": {"type": "boolean", "default": False,
                               "description": "For split BTF, plan only the module's own types plus the base types "
                               "they use, not the whole base (default false: plan everything parsed)."},
                "offset": offset_schema("Index of the first planned type definition to return."),
                "limit": limit_schema(100, 1000, "Most type definitions to return (default 100)."),
            },
            ["path"],
        ),
        impl=_parse_btf,
        data_schema=DATA_SCHEMA,
    )
]
