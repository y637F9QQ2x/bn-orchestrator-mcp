"""Adapter for the jni-natives plugin (JNI Native Map): one raw_bytes tool and two none tools.

The plugin maps Java native methods to the functions that implement them.  Its
pure core finds ``JNINativeMethod {name, signature, fnPtr}`` tables in the
mapped data of a binary (Android packed and RELR relocations applied), decodes
JVM method descriptors into JNI C prototypes and mangled export names, and
decodes ``Java_`` export symbols.

Only the parts that work without a live Binary Ninja session are exposed:

* ``jni-natives.scan_tables`` (raw_bytes): the core maps an ELF container into
  memory itself (``elf.parse_elf`` -> ``elf.map_image`` -> the Android packed
  and RELR relocation overlay ``relocs.overlay_for_elf``), then sweeps the
  non-executable data for ``JNINativeMethod`` tables (``scan.find_tables``),
  finds ``[class name][table]`` data records (``scan.find_registration_records``)
  and builds the native-method map (``bind.build_map`` with no IL-resolved
  registration calls).  ``elf.map_image`` is ELF-only, so this tool handles ELF
  shared objects; PE and Mach-O are only handled through a live view.  The scan
  gives the scan-origin methods and the data-record class hints with C
  prototypes, but NOT the ``RegisterNatives``-resolved class names (which need
  IL dataflow) nor the ``Java_`` export methods (which need dynamic-symbol
  parsing); those are live-Binary-Ninja only.
* ``jni-natives.parse_descriptor`` (none): parse a JVM method descriptor into
  its JNI C prototype and the mangled short and long native-method names.
* ``jni-natives.decode_export`` (none): decode a ``Java_`` export symbol into
  its class name, method name and (for a long name) argument descriptor.

Everything that mutates the view, reads the view's IL/symbols or resolves
``RegisterNatives`` is left to the live plugin and is not exposed.
"""

from __future__ import annotations

import struct
from typing import Any, Dict, List, Optional

from ..errors import AnalysisError, InputError, LimitExceededError, UnsupportedBinaryError
from .base import (
    MAX_ADDRESS,
    PATH_SCHEMA,
    RAW_BYTES,
    NONE,
    CallContext,
    address_schema,
    current_context,
    define_tool,
    hex_address,
    object_schema,
    parse_address,
)

PLUGIN_ID = "jni-natives"
PACKAGE = "jni_natives"

#: jni_natives.core.scan.DEFAULT_MAX_ENTRIES: the scan keeps at most this many table entries.
MAX_ENTRIES = 200_000
#: jni_natives.core.scan.DEFAULT_MAX_TABLES: the scan keeps at most this many tables.
MAX_TABLES = 50_000
#: jni_natives.core.scan.DEFAULT_MAX_TEXT / jni_natives.core.elf.MAX_IMAGE: the data scan limit in bytes.
MAX_SCAN_BYTES = 512 << 20
#: jni_natives.core.bind.MAX_CONFLICTS: the map lists at most this many conflicting functions.
MAX_CONFLICTS = 20_000
#: jni_natives.core.jni.MAX_DESCRIPTOR: longest descriptor the parser accepts (characters).
MAX_DESCRIPTOR = 4096
#: jni_natives.core.jni.MAX_NAME: longest method name the parser accepts.
MAX_NAME = 1024
#: jni_natives.core.jni.MAX_SLOTS: a method descriptor takes at most this many parameter slots.
MAX_SLOTS = 255
#: A generous cap on the diagnostic notes one scan produces (the core emits far fewer).
MAX_NOTES = 4096
#: Ranges a caller may pass to scan_tables.
MAX_RANGES = 4096

#: Exceptions a hardened core should never raise but a hostile ELF might provoke; turned into
#: analysis_failed instead of an internal error (as the go-recover adapter does).
_CORE_DEFECTS = (ArithmeticError, LookupError, ValueError, RecursionError, struct.error)

# ---------------------------------------------------------------------------
# output schemas
# ---------------------------------------------------------------------------

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
NULLABLE_HEX = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}
NULLABLE_STR = {"type": ["string", "null"]}

FILE_SCHEMA = {
    "type": "object",
    "required": ["name", "ptrsize", "big_endian"],
    "properties": {
        "name": {"type": "string", "description": "Base name of the analysed file."},
        "ptrsize": {"enum": [4, 8], "description": "Pointer size in bytes of the ELF (4 for ELFCLASS32, 8 for "
                    "ELFCLASS64)."},
        "big_endian": {"type": "boolean", "description": "True when the ELF stores multi-byte values big-endian."},
    },
}

METHOD_ROW = {
    "type": "object",
    "required": ["class_name", "method", "signature", "function", "thumb", "origin", "entry", "jni_name",
                 "prototype", "shared", "external", "fast"],
    "properties": {
        "class_name": dict(NULLABLE_STR, description="Java binary class name the method belongs to (from a "
                           "[class name][table] data record, as FindClass takes it), or null when nothing names it."),
        "method": {"type": "string", "description": "Java native method name (the JNINativeMethod name field)."},
        "signature": dict(NULLABLE_STR, description="JVM method descriptor of the method (e.g. (II)I); null when "
                          "absent."),
        "function": dict(HEX, description="Mapped address of the implementing function (the ARM Thumb bit cleared)."),
        "thumb": {"type": "boolean", "description": "True when the function pointer had the ARM Thumb bit set."},
        "origin": {"enum": ["scan", "record"], "description": "How the method was found: 'scan' (a JNINativeMethod "
                   "table entry that no data record names) or 'record' (an entry a [class name][table] data record "
                   "gives a class). The IL-resolved 'call' origin and the 'export' origin are not produced headless."},
        "entry": dict(NULLABLE_HEX, description="Address of the JNINativeMethod table entry; null when not from a "
                      "table."),
        "jni_name": dict(NULLABLE_STR, description="JNI specification export name (Java_<class>_<method>, the long "
                         "form when the method is overloaded); null when the class is unknown."),
        "prototype": dict(NULLABLE_STR, description="C prototype built from the signature (JNIEnv*, jobject and the "
                          "JNI parameter and return types), rendered with the jni_name or the method name; null when "
                          "it could not be built."),
        "shared": {"type": "boolean", "description": "True when more than one native method maps to this function."},
        "external": {"type": "boolean", "description": "Always false in this headless scan: marking a function as an "
                     "import or stub needs a live Binary Ninja view."},
        "fast": {"type": "boolean", "description": "True for a legacy fast-native signature (a leading ! in the "
                 "descriptor)."},
    },
}

ENTRY_ROW = {
    "type": "object",
    "required": ["address", "name", "signature", "function", "name_ptr", "sig_ptr"],
    "properties": {
        "address": dict(HEX, description="Address of the JNINativeMethod entry (three pointers: name, signature, "
                        "fnPtr)."),
        "name": {"type": "string", "description": "Java method name (the entry's name string)."},
        "signature": {"type": "string", "description": "JVM method descriptor (the entry's signature string)."},
        "function": dict(HEX, description="Mapped address of the implementing function (the ARM Thumb bit cleared)."),
        "name_ptr": dict(HEX, description="Pointer value of the name field (Android packed/RELR relocations "
                         "applied)."),
        "sig_ptr": dict(HEX, description="Pointer value of the signature field (Android packed/RELR relocations "
                        "applied)."),
    },
}

TABLE_ROW = {
    "type": "object",
    "required": ["address", "origin", "entries"],
    "properties": {
        "address": dict(HEX, description="Address of the first entry of the table."),
        "origin": {"enum": ["scan"], "description": "How the table was found: 'scan' (a maximal run of JNINativeMethod "
                   "entries found by sweeping the data)."},
        "entries": {"type": "array", "maxItems": MAX_ENTRIES, "items": ENTRY_ROW,
                    "description": f"The table's entries, in order (at most {MAX_ENTRIES}, the core's entry cap)."},
    },
}

RECORD_ROW = {
    "type": "object",
    "required": ["address", "class_name", "table"],
    "properties": {
        "address": dict(HEX, description="Address of the [class name][table] data record (an inferred class hint)."),
        "class_name": {"type": "string", "description": "Java binary class name the record names (as FindClass takes "
                       "it)."},
        "table": dict(HEX, description="Address of the method table the record points at."),
    },
}

CONFLICT_ROW = {
    "type": "object",
    "required": ["function", "messages"],
    "properties": {
        "function": dict(HEX, description="Address of the function the conflict is about."),
        "messages": {"type": "array", "maxItems": MAX_ENTRIES, "items": {"type": "string"},
                     "description": "Descriptions of the methods that share this function with disagreeing "
                     "signatures."},
    },
}

SCAN_DATA = {
    "type": "object",
    "required": ["file", "methods", "tables", "registration_records", "conflicts", "notes", "truncated"],
    "properties": {
        "file": FILE_SCHEMA,
        "methods": {"type": "array", "maxItems": MAX_ENTRIES, "items": METHOD_ROW,
                    "description": "The native methods found, one per (table entry, class) pair, sorted by class, "
                    f"method, signature and entry (at most {MAX_ENTRIES}, the core's entry cap)."},
        "tables": {"type": "array", "maxItems": MAX_TABLES, "items": TABLE_ROW,
                   "description": f"The JNINativeMethod tables found, sorted by address (at most {MAX_TABLES})."},
        "registration_records": {"type": "array", "maxItems": MAX_ENTRIES, "items": RECORD_ROW,
                                 "description": "The [class name][table] data records found (class hints), sorted by "
                                 f"address (at most {MAX_ENTRIES})."},
        "conflicts": {"type": "array", "maxItems": MAX_CONFLICTS, "items": CONFLICT_ROW,
                      "description": f"Functions shared by methods with disagreeing signatures (at most "
                      f"{MAX_CONFLICTS})."},
        "notes": {"type": "array", "maxItems": MAX_NOTES, "items": {"type": "string"},
                  "description": "Diagnostic notes about the scan and the relocation handling."},
        "truncated": {"type": "boolean", "description": "True when a scan cap was hit and the result may be "
                      "incomplete (see notes)."},
    },
}

C_TYPES = {
    "type": "object",
    "required": ["params", "ret"],
    "properties": {
        "params": {"type": "array", "maxItems": MAX_SLOTS, "items": {"type": "string"},
                   "description": "The JNI C type of each parameter, in order."},
        "ret": {"type": "string", "description": "The JNI C type of the return value (void for V)."},
    },
}

DESCRIPTOR_DATA = {
    "type": "object",
    "required": ["descriptor", "params", "ret", "fast", "c_types", "prototype", "short_name", "long_name"],
    "properties": {
        "descriptor": {"type": "string", "description": "The normalized descriptor that was parsed (echoed, with a "
                       "leading ! for a fast native)."},
        "params": {"type": "array", "maxItems": MAX_SLOTS, "items": {"type": "string"},
                   "description": "The parameter field descriptors in order (e.g. I, Ljava/lang/String;)."},
        "ret": {"type": "string", "description": "The return field descriptor (V for void)."},
        "fast": {"type": "boolean", "description": "True when the descriptor had the legacy fast-native ! prefix."},
        "c_types": dict(C_TYPES, description="The JNI C types of the parameters and the return value."),
        "prototype": {"type": "string", "description": "The full C prototype: <ret> <name>(JNIEnv* env, jobject obj, "
                      "...), where <name> is the JNI short name when class_name and method_name are given, else the "
                      "method name."},
        "short_name": dict(NULLABLE_STR, description="The JNI short export name Java_<class>_<method>; null when "
                           "class_name or method_name was not given."),
        "long_name": dict(NULLABLE_STR, description="The JNI long export name Java_<class>_<method>__<args>; null "
                          "when class_name or method_name was not given."),
    },
}

EXPORT_DATA = {
    "type": "object",
    "required": ["symbol", "decoded"],
    "properties": {
        "symbol": {"type": "string", "description": "The symbol that was decoded (echoed)."},
        "decoded": {
            "type": ["object", "null"],
            "required": ["class_name", "method", "arg_descriptor"],
            "properties": {
                "class_name": {"type": "string", "description": "The Java binary class name (e.g. java/lang/String)."},
                "method": {"type": "string", "description": "The Java method name."},
                "arg_descriptor": dict(NULLABLE_STR, description="The argument field descriptors of a long name "
                                       "(without parentheses); null for a short name."),
            },
            "description": "The decoded parts, or null when the symbol is not a JNI Java_ export name.",
        },
    },
}

# ---------------------------------------------------------------------------
# input schemas
# ---------------------------------------------------------------------------

RANGE_SCHEMA = {
    "type": "array",
    "minItems": 2,
    "maxItems": 2,
    "items": address_schema("A virtual address; the two values are the start (inclusive) and end (exclusive) of the "
                            "range."),
    "description": "A [start, end) address range to scan, as two addresses.",
}


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _hex(value: int) -> str:
    """The output form of an address the core computed; a value outside 0 .. 2**64-1 is wrapped (hostile data)."""
    if isinstance(value, int) and not isinstance(value, bool) and not 0 <= value <= MAX_ADDRESS:
        ctx = current_context()
        if ctx is not None:
            ctx.warn("some addresses computed from the file lie outside 0 .. 2**64-1 (corrupt data); they are shown "
                     "modulo 2**64")
        value &= MAX_ADDRESS
    return hex_address(value)


def _prototype_text(method: Any) -> Optional[str]:
    proto = method.prototype
    if proto is None:
        return None
    name = method.jni_name or method.method or "jni_function"
    try:
        return proto.render(name)
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# raw_bytes tool
# ---------------------------------------------------------------------------


def _scan_tables(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    binary = ctx.binary
    binary.require_format("elf")  # unsupported_binary for anything else (map_image is ELF-only)
    if binary.size == 0:
        raise UnsupportedBinaryError(f"{binary.name} is empty: there are no JNINativeMethod tables to find")
    elf = ctx.import_core(PLUGIN_ID, PACKAGE, "elf")
    relocs = ctx.import_core(PLUGIN_ID, PACKAGE, "relocs")
    scan = ctx.import_core(PLUGIN_ID, PACKAGE, "scan")
    bind = ctx.import_core(PLUGIN_ID, PACKAGE, "bind")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")

    data = binary.data
    size = binary.size

    def read_cb(offset: int, length: int) -> bytes:
        return data[offset:offset + length]

    user_ranges = None
    if "scan_ranges" in args:
        user_ranges = [(parse_address(pair[0], "scan_ranges start"), parse_address(pair[1], "scan_ranges end"))
                       for pair in args["scan_ranges"]]
    max_scan = args["max_scan_bytes"]
    try:
        info = elf.parse_elf(read_cb, size)
        image = elf.map_image(info, read_cb)
        overlay, summary = relocs.overlay_for_elf(info, read_cb, image, 0, should_cancel=ctx.should_stop, plain=True)
        image = image.with_overlay(overlay)
        ranges = user_ranges if user_ranges is not None else \
            [(region.start, region.end) for region in image.regions if not region.executable]
        cache = scan.ScanCache(image)
        result = scan.find_tables(image, ranges, max_bytes=max_scan, should_cancel=ctx.should_stop, cache=cache)
        table_starts = [entry.address for table in result.tables for entry in table.entries]
        record_notes: List[str] = []
        records = scan.find_registration_records(image, ranges, table_starts, should_cancel=ctx.should_stop,
                                                 max_bytes=max_scan, cache=cache, notes=record_notes)
        nmap = bind.build_map(image, result.tables, concrete_calls=(), records=records, ptrsize=image.ptrsize,
                              notes=tuple(result.notes) + tuple(record_notes), should_cancel=ctx.should_stop,
                              cache=cache)
    except errors.AnalysisCancelled:
        ctx.check()  # raises the precise error: timeout or cancelled
        raise
    except errors.LimitError as exc:  # a core hard cap the schema cannot bound (LimitError subclasses ParseError)
        raise LimitExceededError(f"{binary.name} exceeds a core limit: {exc}") from None
    except errors.ParseError as exc:
        raise AnalysisError(f"the ELF of {binary.name} could not be parsed: {exc}") from None
    except _CORE_DEFECTS as exc:  # a hostile ELF can still trip the core
        raise AnalysisError(f"the JNI metadata of {binary.name} could not be decoded: the jni-natives core failed on "
                            f"it ({type(exc).__name__}: {str(exc)[:200]}); its ELF structure is probably corrupt"
                            ) from None

    methods = [
        {
            "class_name": method.class_name,
            "method": method.method,
            "signature": method.signature,
            "function": _hex(method.function),
            "thumb": bool(method.thumb),
            "origin": method.origin,
            "entry": _hex(method.entry) if method.entry is not None else None,
            "jni_name": method.jni_name,
            "prototype": _prototype_text(method),
            "shared": bool(method.shared),
            "external": bool(method.external),
            "fast": bool(method.fast),
        }
        for method in nmap.methods
    ]
    tables = [
        {
            "address": _hex(table.address),
            "origin": table.origin,
            "entries": [
                {
                    "address": _hex(entry.address),
                    "name": entry.name,
                    "signature": entry.signature,
                    "function": _hex(entry.function),
                    "name_ptr": _hex(entry.name_ptr),
                    "sig_ptr": _hex(entry.sig_ptr),
                }
                for entry in table.entries
            ],
        }
        for table in nmap.tables
    ]
    records_out = [{"address": _hex(record.address), "class_name": record.class_name, "table": _hex(record.table)}
                   for record in records]
    conflicts = [{"function": _hex(function), "messages": list(texts)} for function, texts in nmap.conflicts]
    notes: List[str] = []
    for note in list(nmap.notes) + list(cache.notes) + list(summary.notes):
        if note not in notes:
            notes.append(note)
    if result.truncated:
        ctx.mark_truncated("the data scan hit a cap; the result may be incomplete (see notes)")
    return {
        "file": {"name": binary.name, "ptrsize": image.ptrsize, "big_endian": bool(image.big_endian)},
        "methods": methods,
        "tables": tables,
        "registration_records": records_out,
        "conflicts": conflicts,
        "notes": notes,
        "truncated": bool(result.truncated),
    }


# ---------------------------------------------------------------------------
# none tools
# ---------------------------------------------------------------------------


def _parse_descriptor(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    jni = ctx.import_core(PLUGIN_ID, PACKAGE, "jni")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    jlong = args["jlong_type"]
    try:
        desc = jni.parse_method_descriptor(args["descriptor"], allow_fast=True)
    except errors.ParseError as exc:  # ParseError and its LimitError subclass
        raise InputError(f"not a valid JVM method descriptor: {exc}") from None
    class_name = args.get("class_name")
    method_name = args.get("method_name")
    short_name = long_name = None
    if class_name is not None and method_name is not None:
        short_name = jni.mangle(class_name, method_name)
        long_name = jni.mangle(class_name, method_name, desc.args)
    proto = jni.prototype(desc, stdcall=args["stdcall"], jlong_type=jlong)
    return {
        "descriptor": desc.text,
        "params": list(desc.params),
        "ret": desc.ret,
        "fast": bool(desc.fast),
        "c_types": {"params": [jni.c_type(field, jlong) for field in desc.params], "ret": jni.c_type(desc.ret, jlong)},
        "prototype": proto.render(short_name or method_name or "jni_function"),
        "short_name": short_name,
        "long_name": long_name,
    }


def _decode_export(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    jni = ctx.import_core(PLUGIN_ID, PACKAGE, "jni")
    result = jni.decode_export(args["symbol"], 0, args["pe_x86"], args["macho"])
    decoded = None
    if result is not None:
        decoded = {"class_name": result.class_name, "method": result.method,
                   "arg_descriptor": result.arg_descriptor}
    return {"symbol": args["symbol"], "decoded": decoded}


# ---------------------------------------------------------------------------
# tool definitions
# ---------------------------------------------------------------------------

TOOLS = [
    define_tool(
        name="jni-natives.scan_tables",
        title="Map JNI native methods from an ELF shared object",
        description=(
            "Map the Java native methods of an ELF shared object (an Android .so) to the functions that implement "
            "them, from the file bytes alone. The core builds the loaded image with Android packed and RELR "
            "relocations applied, sweeps the non-executable data for JNINativeMethod {name, signature, fnPtr} tables "
            "(so tables whose pointers exist only in relocations are found), and reads any [class name][table] data "
            "records as class hints. Returns the native-method map (each method's class when a record names it, Java "
            "method name, JVM signature, implementing function, JNI export name and C prototype), the tables with "
            "their entries, the data records, shared-function conflicts and diagnostic notes. This headless scan does "
            "NOT include the RegisterNatives-resolved class names (which need IL dataflow) or the Java_ export "
            "methods (which need dynamic-symbol parsing); those are only available inside Binary Ninja."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "max_scan_bytes": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_SCAN_BYTES,
                    "default": MAX_SCAN_BYTES,
                    "description": f"Stop sweeping data for tables and records after this many bytes (default "
                    f"{MAX_SCAN_BYTES}, the core's limit).",
                },
                "scan_ranges": {
                    "type": "array",
                    "maxItems": MAX_RANGES,
                    "items": dict(RANGE_SCHEMA),
                    "description": "Virtual-address ranges to search, each as [start, end) addresses; default: every "
                    "non-executable mapped region.",
                },
            },
            ["path"],
        ),
        impl=_scan_tables,
        data_schema=SCAN_DATA,
    ),
    define_tool(
        name="jni-natives.parse_descriptor",
        title="Parse a JVM method descriptor into a JNI prototype",
        description=(
            "Parse a JVM method descriptor such as (Ljava/lang/String;I)V into its parameter and return field "
            "descriptors, their JNI C types, and the full C prototype ret name(JNIEnv* env, jobject obj, ...). When "
            "class_name and method_name are given, also return the JNI short name (Java_<class>_<method>) and long "
            "name (Java_<class>_<method>__<args>). A leading ! marks a legacy fast-native signature."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "descriptor": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": MAX_DESCRIPTOR,
                    "description": "A JVM method descriptor such as (II)I or (Ljava/lang/String;)V; a leading ! marks "
                    "a legacy fast-native signature.",
                },
                "class_name": {
                    "type": "string",
                    "maxLength": MAX_DESCRIPTOR,
                    "description": "Optional Java binary class name (e.g. com/example/Native) used to build the JNI "
                    "export names.",
                },
                "method_name": {
                    "type": "string",
                    "maxLength": MAX_NAME,
                    "description": "Optional Java method name used to build the JNI export names.",
                },
                "jlong_type": {
                    "type": "string",
                    "maxLength": 64,
                    "default": "jlong",
                    "description": "C type used for the Java long (J) type; default jlong (pass int64_t for an "
                    "LP64-on-ILP32 view).",
                },
                "stdcall": {
                    "type": "boolean",
                    "default": False,
                    "description": "Render the prototype with the __stdcall calling convention (32-bit Windows).",
                },
            },
            ["descriptor"],
        ),
        impl=_parse_descriptor,
        data_schema=DESCRIPTOR_DATA,
    ),
    define_tool(
        name="jni-natives.decode_export",
        title="Decode a JNI Java_ export name",
        description=(
            "Decode a JNI Java_ export symbol name into its class name, method name and, for a long name, the "
            "argument descriptor. The _1/_2/_3/_0xxxx escapes of the JNI name mangling are reversed. Returns null in "
            "the decoded field when the symbol is not a Java_ export name."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "symbol": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 2 * MAX_DESCRIPTOR,
                    "description": "The exported symbol name to decode (e.g. Java_com_example_Foo_bar or "
                    "Java_com_example_Foo_bar__Ljava_lang_String_2).",
                },
                "pe_x86": {
                    "type": "boolean",
                    "default": False,
                    "description": "Strip the leading underscore and @N suffix of 32-bit Windows __stdcall export "
                    "names.",
                },
                "macho": {
                    "type": "boolean",
                    "default": False,
                    "description": "Strip the leading underscore Mach-O symbols carry (_Java_...).",
                },
            },
            ["symbol"],
        ),
        impl=_decode_export,
        data_schema=EXPORT_DATA,
    ),
]
