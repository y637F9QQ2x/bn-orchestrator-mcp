"""Adapter for the crypto-finder plugin (Crypto Finder): a raw_bytes scan, a bn_analysis scorer and a pure lookup.

The plugin finds cryptographic algorithms from the constants and tables they
use.  It generates every signature from the algorithm specifications on each
run (no bundled database), so the heavy, pure precomputation is the catalog
``crypto_finder.core.catalog.build_catalog`` (about half a second); the adapter
builds it once per process and keeps it (the cores keep no state).

Three tools expose the pure core:

* ``crypto-finder.scan_file`` (``raw_bytes``): scan the file bytes for the
  catalog's tables and the ML-KEM/ML-DSA NTT tables and return the inventory.
  The core maps the whole file as one region at base 0, so every reported
  address is a FILE OFFSET, not a virtual address.
* ``crypto-finder.score_functions`` (``bn_analysis``): score per-function MLIL
  constants and rotation/shift amounts to rank which algorithms each function
  implements.  The caller supplies the MLIL facts (Binary Ninja data).
* ``crypto-finder.identify_constant`` (``none``): list the named cryptographic
  constants one integer value could be, including negated, byte-swapped and
  32-bit-half variants.

What needs a live Binary Ninja session is not exposed: naming, typing, tagging
and commenting tables and functions, the constant renderer that shows
``0x5a827999 /* SHA1_K0 */`` in pseudo-code, removing annotations, the stored
per-view state, table code-reference discovery and SHA-256 file hashing for the
report metadata.
"""

from __future__ import annotations

import threading
from typing import Any, Dict, List, Mapping, Tuple

from ..errors import InputError
from .base import (
    BN_ANALYSIS,
    NONE,
    PATH_SCHEMA,
    RAW_BYTES,
    CallContext,
    address_schema,
    define_tool,
    hex_address,
    limit_schema,
    object_schema,
    offset_schema,
    parse_address,
)

PLUGIN_ID = "crypto-finder"
PACKAGE = "crypto_finder"

# ---------------------------------------------------------------------------
# core caps mirrored for the schema bounds (crypto_finder.core.*)
# ---------------------------------------------------------------------------
#: crypto_finder.core.code.MAX_CONSTANTS: constants kept per function (the core drops the rest).
MAX_CONSTANTS = 4096
#: crypto_finder.core.code.MAX_OPS: rotation/shift amounts kept per function.
MAX_OPS = 256
#: crypto_finder.core.code.MAX_NAME: a function name is truncated to this; the schema allows a little more.
MAX_NAME = 4096
#: Binary Ninja functions accepted by score_functions in one call (a value a model can relay).
MAX_FUNCTIONS_IN = 20_000
#: crypto_finder.core.scan.ScanBudget.total_hits: the core lists at most this many tables in a run.
MAX_TABLE_HITS = 4096
#: crypto_finder.core.inventory.MAX_LOCATIONS: locations listed per algorithm (the count is always complete).
MAX_LOCATIONS = 64
#: Distinct families named in one algorithm record or claim (an ambiguity group); far above any real group.
MAX_FAMILIES = 64
#: Algorithm records in a report (bounded by the fixed family set and the groups found).
MAX_ALGORITHMS = 4096
#: Per-claim list caps (bounded by a family's constant/fingerprint set).
MAX_CLAIM_ITEMS = 4096
#: Named-constant matches one value can have (bounded by the code index).
MAX_MATCHES = 256
#: Most bytes scan_file reads of the file (the whole file is otherwise scanned; files load under the loader cap).
MAX_SCAN_BYTES = 2 << 30

# ---------------------------------------------------------------------------
# shared output-schema fragments
# ---------------------------------------------------------------------------
HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
NULLABLE_HEX = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}
#: Confidence of a finding; crypto_finder.core.families.Level.label never emits "none" in a report.
CONFIDENCE = {"enum": ["low", "medium", "high"],
              "description": "Confidence: low (a single shared constant), medium (a partial table or a few "
              "constants of one algorithm) or high (a complete table or many constants/fingerprints)."}
#: crypto_finder.core.families.Family.kind values, plus "mixed" for an ambiguity group spanning several kinds.
ALGORITHM_KINDS = ["hash", "block-cipher", "stream-cipher", "checksum", "prng", "public-key", "pqc", "mixed"]
#: CycloneDX 1.6 algorithmProperties.primitive values (crypto_finder.core.families.CBOM_PRIMITIVES); the core
#: emits one of these or null (a checksum/PRNG family, or an ambiguity group with no single primitive).
CBOM_PRIMITIVES = ["drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash", "pke", "xof", "kdf",
                   "key-agree", "kem", "ae", "combiner", "other", "unknown"]

LOCATION = {
    "type": "object",
    "required": ["kind", "location", "context"],
    "properties": {
        "kind": {"enum": ["table", "file-offset", "function"],
                 "description": "Where the evidence sits: table (a table in a mapped region), file-offset (a table "
                 "in file bytes outside any mapped region) or function (a scored function)."},
        "location": dict(NULLABLE_HEX, description="Address of the evidence as a 0x hex string (for scan_file a file "
                         "offset); null when unknown."),
        "context": {"type": "string", "description": "Name of the table or function at this location."},
    },
}

ALGORITHM = {
    "type": "object",
    "required": ["id", "families", "name", "kind", "primitive", "confidence", "parameter", "quantum_vulnerable",
                 "tables", "pqc_tables", "functions", "locations"],
    "properties": {
        "id": {"type": "string", "description": "Stable id: the family ids joined with '+' (for example 'sha256', or "
               "'sha256+blake2s' for an unresolved ambiguity group)."},
        "families": {"type": "array", "maxItems": MAX_FAMILIES, "items": {"type": "string"},
                     "description": "Family ids this record covers (more than one for an ambiguity group)."},
        "name": {"type": "string", "description": "Display name, for example 'SHA-256' or 'SHA-256/BLAKE2s'."},
        "kind": {"enum": ALGORITHM_KINDS,
                 "description": "Kind of the algorithm; 'mixed' when a group spans several kinds."},
        "primitive": {"type": ["string", "null"], "enum": CBOM_PRIMITIVES + [None],
                      "description": "CycloneDX 1.6 cryptographic primitive, or null for a checksum/PRNG family or a "
                      "group with no single primitive."},
        "confidence": CONFIDENCE,
        "parameter": {"type": ["string", "null"],
                      "description": "Parameter set fixed by the evidence (for example '256' for SHA-256, '2048' for a "
                      "MODP group); null when not determined."},
        "quantum_vulnerable": {"type": "boolean", "description": "True when the algorithm is broken by a quantum "
                               "computer (public-key families)."},
        "tables": {"type": "integer", "minimum": 0, "description": "Number of constant tables attributed to it."},
        "pqc_tables": {"type": "integer", "minimum": 0, "description": "Number of ML-KEM/ML-DSA NTT tables."},
        "functions": {"type": "integer", "minimum": 0, "description": "Number of scored functions attributed to it."},
        "locations": {"type": "array", "maxItems": MAX_LOCATIONS, "items": LOCATION,
                      "description": f"Up to {MAX_LOCATIONS} evidence locations (the tables/functions counts are "
                      "complete even when this list is cut)."},
    },
}

TABLE = {
    "type": "object",
    "required": ["address", "file_offset", "region", "name", "families", "layout", "element_size", "byte_order",
                 "count", "signed", "matched_bytes", "total_bytes", "complete", "confidence", "source", "detail"],
    "properties": {
        "address": dict(NULLABLE_HEX, description="Address of the table as a 0x hex string; null when it is outside "
                        "every mapped region. For scan_file the whole file is one region at base 0, so this is a "
                        "FILE OFFSET."),
        "file_offset": dict(NULLABLE_HEX, description="File offset of the table as a 0x hex string; null when not "
                            "known. For scan_file it equals address."),
        "region": {"enum": ["segment", "raw", "unmapped"],
                   "description": "Region kind the table was found in; scan_file always reports 'raw'."},
        "name": {"type": "string", "description": "Table name, for example AES_SBOX or SHA256_K."},
        "families": {"type": "array", "maxItems": MAX_FAMILIES, "items": {"type": "string"},
                     "description": "Family ids the table belongs to (more than one for an ambiguity group)."},
        "layout": {"type": "string", "description": "How the table is stored: u8 (bytes), le/be (16/32/64-bit words), "
                   "hl_le/lh_be (64-bit values as 32-bit word pairs), dbl_le (each word twice), dup16_le (each 16-byte "
                   "row twice), ilv_eo_le (bit-interleaved Keccak), w4_ms_le/bn_be (big-number limbs); for an "
                   "ML-KEM/ML-DSA table it is the byte order ('le' or 'be')."},
        "element_size": {"type": "integer", "minimum": 1, "description": "Size in bytes of one table element."},
        "byte_order": {"type": ["string", "null"], "enum": ["le", "be", None],
                       "description": "Byte order of the stored words: 'le', 'be', or null for a byte string."},
        "count": {"type": "integer", "minimum": 0, "description": "Number of matched elements (matched_bytes / "
                  "element_size)."},
        "signed": {"type": "boolean", "description": "True when the elements are stored signed."},
        "matched_bytes": {"type": "integer", "minimum": 0, "description": "Bytes of the table that matched."},
        "total_bytes": {"type": "integer", "minimum": 0, "description": "Bytes of the complete table."},
        "complete": {"type": "boolean", "description": "True when the whole table matched (not a truncated prefix)."},
        "confidence": CONFIDENCE,
        "source": {"enum": ["pattern", "pqc"],
                   "description": "How it was found: 'pattern' (a catalog table pattern) or 'pqc' (the ML-KEM/ML-DSA "
                   "multiset search, which also finds reordered copies)."},
        "detail": {"type": "string", "description": "Human-readable note (for example 'complete' or 'first N of M "
                   "bytes')."},
    },
}

FINGERPRINT = {
    "type": "array",
    "minItems": 3,
    "maxItems": 3,
    "prefixItems": [
        {"enum": ["rol", "shl", "shr"], "description": "Operation: rol (rotate left), shl (shift left) or shr "
         "(shift right); a right rotation is recorded as the equivalent left rotation."},
        {"type": "integer", "minimum": 0, "description": "Rotation or shift amount in bits."},
        {"type": "integer", "minimum": 1, "description": "Operand width in bytes."},
    ],
    "description": "A matched rotation/shift fingerprint as [op, amount, width].",
}

LABEL = {
    "type": "array",
    "minItems": 3,
    "maxItems": 3,
    "prefixItems": [
        dict(HEX, description="The immediate value as a 0x hex string."),
        {"type": "integer", "minimum": 1, "description": "Operand width in bytes."},
        {"type": "string", "description": "The constant name shown for it, for example SHA256_K0."},
    ],
    "description": "A labelled immediate as [value, width, label].",
}

CLAIM = {
    "type": "object",
    "required": ["families", "name", "confidence", "constants", "fingerprints", "tables", "labels"],
    "properties": {
        "families": {"type": "array", "maxItems": MAX_FAMILIES, "items": {"type": "string"},
                     "description": "Family ids this claim covers (more than one for an ambiguity group)."},
        "name": {"type": "string", "description": "Display name of the algorithm or group, for example 'SHA-256'."},
        "confidence": CONFIDENCE,
        "constants": {"type": "array", "maxItems": MAX_CLAIM_ITEMS, "items": {"type": "string"},
                      "description": "Names of the matched constants, for example SHA256_K0."},
        "fingerprints": {"type": "array", "maxItems": MAX_CLAIM_ITEMS, "items": FINGERPRINT,
                         "description": "Matched rotation/shift fingerprints."},
        "tables": {"type": "array", "maxItems": MAX_CLAIM_ITEMS, "items": {"type": "string"},
                   "description": "Names of tables attributed to the function (empty from score_functions, which has "
                   "no table references)."},
        "labels": {"type": "array", "maxItems": MAX_CLAIM_ITEMS, "items": LABEL,
                   "description": "The matched immediates with the constant name each stands for."},
    },
}

FUNCTION = {
    "type": "object",
    "required": ["start", "name", "confidence", "claims"],
    "properties": {
        "start": dict(HEX, description="Start address of the function as a 0x hex string."),
        "name": {"type": "string", "description": "Function name as supplied."},
        "confidence": CONFIDENCE,
        "claims": {"type": "array", "maxItems": MAX_ALGORITHMS, "items": CLAIM,
                   "description": "The algorithms (or ambiguity groups) the function shows evidence of."},
    },
}

LIMIT = {
    "type": "object",
    "required": ["name", "detail"],
    "properties": {
        "name": {"type": "string", "description": "Stable id of the cap that was reached."},
        "detail": {"type": "string", "description": "Human-readable explanation of what was cut."},
    },
}

FILE = {
    "type": "object",
    "required": ["name", "size", "sha256"],
    "properties": {
        "name": {"type": "string", "description": "Base name of the scanned file."},
        "size": {"type": "integer", "minimum": 0, "description": "Size of the file in bytes."},
        "sha256": {"type": "string", "description": "SHA-256 of the file bytes the loader read."},
    },
}

SETTINGS = {
    "type": "object",
    "required": ["scan_pqc", "base", "max_scan_bytes"],
    "properties": {
        "scan_pqc": {"type": "boolean", "description": "Whether the ML-KEM/ML-DSA search ran."},
        "base": {"type": "integer", "description": "Base address the file was mapped at: always 0, so every table "
                 "address is a file offset."},
        "max_scan_bytes": {"type": ["integer", "null"], "minimum": 1,
                           "description": "The byte cap applied, or null when the whole file was scanned."},
    },
}


def _page_schema(item_schema: Mapping[str, Any], max_items: int, what: str) -> Dict[str, Any]:
    """A self-describing page object (as ``ctx.page`` returns) whose items are ``item_schema``."""
    return {
        "type": "object",
        "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
        "properties": {
            "items": {"type": "array", "maxItems": max_items, "items": dict(item_schema),
                      "description": f"The {what} on this page."},
            "total": {"type": "integer", "minimum": 0, "description": f"Total {what} before paging."},
            "offset": {"type": "integer", "minimum": 0, "description": "Index of the first item on this page."},
            "limit": {"type": "integer", "minimum": 1, "description": "Requested page size."},
            "returned": {"type": "integer", "minimum": 0, "description": "Items on this page."},
            "truncated": {"type": "boolean", "description": "True when items before or after this page exist."},
            "next_offset": {"type": ["integer", "null"], "minimum": 0,
                            "description": "Offset of the next page, or null when this is the last one."},
        },
    }


SCAN_DATA = {
    "type": "object",
    "required": ["format", "version", "file", "settings", "algorithms", "tables", "functions", "skipped", "limits",
                 "stats"],
    "properties": {
        "format": {"const": "crypto-finder-report", "description": "Always \"crypto-finder-report\"."},
        "version": {"type": "integer", "minimum": 1, "description": "Report format version (currently 1)."},
        "file": FILE,
        "settings": SETTINGS,
        "algorithms": {"type": "array", "maxItems": MAX_ALGORITHMS, "items": ALGORITHM,
                       "description": "The algorithms found, highest confidence first."},
        "tables": _page_schema(TABLE, 2000, "tables"),
        "functions": {"type": "array", "maxItems": MAX_ALGORITHMS, "items": FUNCTION,
                      "description": "Always empty for scan_file: no IL is available from raw bytes (use "
                      "crypto-finder.score_functions)."},
        "skipped": {"type": "object", "additionalProperties": {"type": "integer", "minimum": 0},
                    "description": "Parts skipped, each mapped to a count (empty for scan_file)."},
        "limits": {"type": "array", "maxItems": 256, "items": LIMIT,
                   "description": "Work caps that were reached during the scan."},
        "stats": {"type": "object", "additionalProperties": {"type": "integer"},
                  "description": "Scan statistics (for example bytes_scanned)."},
    },
}

SCORE_DATA = {
    "type": "object",
    "required": ["algorithms", "functions"],
    "properties": {
        "algorithms": {"type": "array", "maxItems": MAX_ALGORITHMS, "items": ALGORITHM,
                       "description": "The algorithms the scored functions imply, highest confidence first."},
        "functions": _page_schema(FUNCTION, 2000, "scored functions"),
    },
}

MATCH = {
    "type": "object",
    "required": ["family", "name", "label", "variant", "width", "partner"],
    "properties": {
        "family": {"type": "string", "description": "Family id, for example sha256, aes or crc32."},
        "name": {"type": "string", "description": "The named constant, for example SHA256_K0."},
        "label": {"type": "string", "description": "How it is shown with its variant marked: NAME, -NAME (negated), "
                  "bswap(NAME) (byte-swapped), or NAME_HI / NAME_LO / NAME_EVEN / NAME_ODD for a half of a 64-bit "
                  "constant."},
        "variant": {"enum": ["plain", "negated", "byteswapped", "hi", "lo", "even", "odd"],
                    "description": "Which form of the constant the value equals: plain, negated, byteswapped, or one "
                    "half (hi/lo) or bit-interleaved half (even/odd) of a 64-bit constant."},
        "width": {"type": "integer", "enum": [1, 2, 4, 8],
                  "description": "Width in bytes of the constant form matched (a 64-bit constant's half is width 4)."},
        "partner": dict(NULLABLE_HEX, description="For a half of a 64-bit constant, the other 32-bit half the value "
                        "must also appear with to be that constant; null otherwise."),
    },
}

IDENTIFY_DATA = {
    "type": "object",
    "required": ["value", "width", "matches"],
    "properties": {
        "value": dict(HEX, description="The queried value as a 0x hex string."),
        "width": {"type": ["integer", "null"], "enum": [1, 2, 4, 8, None],
                  "description": "The width in bytes that was queried, or null when every width that can hold the "
                  "value was queried."},
        "matches": {"type": "array", "maxItems": MAX_MATCHES, "items": MATCH,
                    "description": "The named cryptographic constants the value could be (empty when none; common "
                    "values such as small integers are never reported)."},
    },
}

# ---------------------------------------------------------------------------
# the catalog (one expensive pure precomputation, kept per process)
# ---------------------------------------------------------------------------
_CATALOG_LOCK = threading.Lock()
_CATALOG: Mapping[Any, Any] = {}


def _catalog(ctx: CallContext) -> Tuple[Any, Any]:
    """The signature catalog, built once per process and keyed by the core module it came from.

    ``build_catalog`` is pure but takes about half a second, so it is cached as
    the contract allows for an expensive pure precomputation: readers take it
    without a lock, a builder holds the module lock (no longer than the call may
    run) and replaces the whole mapping in one assignment.
    """
    global _CATALOG
    catalog_mod = ctx.import_core(PLUGIN_ID, PACKAGE, "catalog")
    cached = _CATALOG.get(catalog_mod)
    if cached is not None:
        return catalog_mod, cached
    with ctx.hold(_CATALOG_LOCK):
        cached = _CATALOG.get(catalog_mod)
        if cached is None:
            cached = catalog_mod.build_catalog()
            _CATALOG = {catalog_mod: cached}
    return catalog_mod, cached


# ---------------------------------------------------------------------------
# implementations
# ---------------------------------------------------------------------------


def _scan_file(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    _mod, catalog = _catalog(ctx)
    scan = ctx.import_core(PLUGIN_ID, PACKAGE, "scan")
    inventory = ctx.import_core(PLUGIN_ID, PACKAGE, "inventory")
    report = ctx.import_core(PLUGIN_ID, PACKAGE, "report")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    binary = ctx.binary
    data = binary.data
    scan_pqc = args["scan_pqc"]
    max_scan_bytes = args.get("max_scan_bytes")
    scanned = data
    if max_scan_bytes is not None and max_scan_bytes < len(data):
        scanned = data[:max_scan_bytes]
        ctx.mark_truncated(f"only the first {max_scan_bytes} of {len(data)} bytes were scanned (max_scan_bytes)")
    try:
        region = scan.scan_bytes(scanned, catalog, 0, scan.ScanBudget(), scan_pqc)
        inv = inventory.build_inventory(catalog, region.hits, region.pqc, findings=(), limits=region.limits,
                                        stats={"bytes_scanned": region.bytes_scanned},
                                        should_cancel=ctx.should_stop)
    except errors.ScanCancelled:
        ctx.check()  # raises the precise error: timeout or cancelled
        raise
    for limit in region.limits:
        ctx.mark_truncated(limit.detail)
    file_info = {"name": binary.name, "size": binary.size, "sha256": binary.sha256}
    settings = {"scan_pqc": scan_pqc, "base": 0, "max_scan_bytes": max_scan_bytes}
    data_out = report.report_json(inv, file_info, settings)
    data_out["tables"] = ctx.page(data_out["tables"], args["offset"], args["limit"])
    return data_out


def _score_functions(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    _mod, catalog = _catalog(ctx)
    code = ctx.import_core(PLUGIN_ID, PACKAGE, "code")
    inventory = ctx.import_core(PLUGIN_ID, PACKAGE, "inventory")
    report = ctx.import_core(PLUGIN_ID, PACKAGE, "report")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    functions = args["analysis"]["functions"]
    try:
        facts = []
        for index, function in enumerate(functions):
            start = parse_address(function["start"], f"analysis.functions[{index}].start")
            constants = [
                (parse_address(item["value"], f"analysis.functions[{index}].constants value"), item["width"],
                 parse_address(item["address"], f"analysis.functions[{index}].constants address"))
                for item in function.get("constants", [])
            ]
            ops = [(item["op"], item["amount"], item["width"]) for item in function.get("ops", [])]
            facts.append(code.FunctionFacts.create(start, function["name"], constants, ops))
        findings = code.analyze_functions(facts, catalog, should_cancel=ctx.should_stop)
        inv = inventory.build_inventory(catalog, (), (), findings=findings, should_cancel=ctx.should_stop)
    except errors.ScanCancelled:
        ctx.check()
        raise
    except errors.ParseError as exc:
        raise InputError(f"invalid function facts: {exc}") from None
    rep = report.report_json(inv, {}, {})
    return {"algorithms": rep["algorithms"], "functions": ctx.page(rep["functions"], args["offset"], args["limit"])}


def _identify_constant(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    _mod, catalog = _catalog(ctx)
    code = ctx.import_core(PLUGIN_ID, PACKAGE, "code")
    value = parse_address(args["value"], "value")
    width = args.get("width")
    if width is not None:
        if value >> (8 * width):
            raise InputError(f"the value {hex_address(value)} does not fit in {width} byte(s)")
        widths = (width,)
    else:
        widths = tuple(w for w in (1, 2, 4, 8) if value >> (8 * w) == 0)
        if not widths:
            raise InputError(f"the value {hex_address(value)} is larger than 8 bytes")
    keys: set = set()
    for item in widths:
        keys.update(code.normalize(value, item))
    seen: set = set()
    matches: List[Dict[str, Any]] = []
    for key in sorted(keys):
        for ref in catalog.code_index.get(key, ()):
            if ref in seen:
                continue
            seen.add(ref)
            matches.append({
                "family": ref.family,
                "name": ref.name,
                "label": ref.label,
                "variant": ref.variant,
                "width": ref.width,
                "partner": hex_address(ref.partner) if ref.partner is not None else None,
            })
    matches.sort(key=lambda match: (match["family"], match["name"], match["variant"], match["width"]))
    return {"value": hex_address(value), "width": width, "matches": matches}


# ---------------------------------------------------------------------------
# input schemas
# ---------------------------------------------------------------------------
_CONSTANT_ITEM = object_schema(
    {
        "value": address_schema("The immediate value (an MLIL_CONST/MLIL_CONST_PTR operand), masked to width."),
        "width": {"type": "integer", "enum": [1, 2, 4, 8],
                  "description": "Operand width in bytes (1, 2, 4 or 8; other widths are ignored by the core)."},
        "address": address_schema("Address of the instruction the immediate is in."),
    },
    ["value", "width", "address"],
)
_OP_ITEM = object_schema(
    {
        "op": {"enum": ["rol", "ror", "shl", "shr"],
               "description": "Rotation or shift: rol/ror (rotate left/right), shl/shr (shift left/right). A ror is "
               "treated as a left rotation by (8*width - amount)."},
        "amount": {"type": "integer", "minimum": 0, "maximum": 255,
                   "description": "Shift or rotation amount in bits (only 0 < amount < 8*width counts)."},
        "width": {"type": "integer", "enum": [1, 2, 4, 8], "description": "Operand width in bytes."},
    },
    ["op", "amount", "width"],
)
ANALYSIS_SCHEMA = object_schema(
    {
        "functions": {
            "type": "array",
            "maxItems": MAX_FUNCTIONS_IN,
            "description": "The functions to score, from Binary Ninja. For each function give its start address and "
            "name (from bn_functions) and, from its MLIL (get_il), the integer immediates it holds "
            "({value, width, address}) and the rotation and shift amounts it uses ({op, amount, width}).",
            "items": object_schema(
                {
                    "start": address_schema("Start address of the function."),
                    "name": {"type": "string", "maxLength": MAX_NAME,
                             "description": "The function's name (for example sub_401000)."},
                    "constants": {"type": "array", "maxItems": MAX_CONSTANTS, "items": _CONSTANT_ITEM,
                                  "description": "The MLIL integer immediates of the function (optional; the core "
                                  "keeps the first distinct ones)."},
                    "ops": {"type": "array", "maxItems": MAX_OPS, "items": _OP_ITEM,
                            "description": "The MLIL rotation and shift amounts of the function (optional)."},
                },
                ["start", "name"],
            ),
        },
    },
    ["functions"],
    description="Per-function MLIL facts obtained from Binary Ninja.",
)

# ---------------------------------------------------------------------------
# tool definitions
# ---------------------------------------------------------------------------
TOOLS = [
    define_tool(
        name="crypto-finder.scan_file",
        title="Scan a file for cryptographic constant tables",
        description=(
            "Scan a file's bytes for cryptographic constant tables (S-boxes, T-tables, round constants, initial "
            "values, CRC tables, curve and group parameters) and the ML-KEM/ML-DSA NTT root tables, then return the "
            "inventory the plugin's report produces: the algorithms found with their confidence, the tables with "
            "their layout and byte order, and scan limits and statistics. The whole file is mapped as one region at "
            "base 0, so every address is a FILE OFFSET, not a virtual address. The functions list is always empty "
            "(no IL is available from raw bytes; use crypto-finder.score_functions). Tables are paged."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "scan_pqc": {"type": "boolean", "default": True,
                             "description": "Also search for ML-KEM and ML-DSA NTT tables, including reordered copies "
                             "(default true)."},
                "max_scan_bytes": {"type": "integer", "minimum": 1, "maximum": MAX_SCAN_BYTES,
                                   "description": "Scan only the first N bytes of the file; default: the whole file."},
                "offset": offset_schema("Index of the first table to return."),
                "limit": limit_schema(100, 2000, "Most tables to return (default 100)."),
            },
            ["path"],
        ),
        impl=_scan_file,
        data_schema=SCAN_DATA,
    ),
    define_tool(
        name="crypto-finder.score_functions",
        title="Rank cryptographic algorithms per function from MLIL",
        description=(
            "Score each supplied function on its own from the integer constants and the rotation and shift amounts "
            "in its MLIL (also negated, byte-swapped and split into 32-bit halves) and rank which cryptographic "
            "algorithms it implements as low, medium or high confidence. Returns the algorithms implied by the "
            "functions and, per function, the claims with their matched constants, fingerprints and labelled "
            "immediates. Results are only as complete as the supplied MLIL facts. Functions are paged."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["get_il", "bn_functions"],
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                "offset": offset_schema("Index of the first scored function to return."),
                "limit": limit_schema(100, 2000, "Most scored functions to return (default 100)."),
            },
            ["analysis"],
        ),
        impl=_score_functions,
        data_schema=SCORE_DATA,
    ),
    define_tool(
        name="crypto-finder.identify_constant",
        title="Identify a value as a named cryptographic constant",
        description=(
            "Given one integer value, list the named cryptographic constants it could be, matching the value itself "
            "and its negated, byte-swapped and (for a 64-bit constant) 32-bit-half and bit-interleaved-half forms. "
            "Each match names the family, the constant, how it is shown (the label), the variant and, for a half of "
            "a 64-bit constant, the other half it must appear with. Values too common to identify (small integers, "
            "simple bit patterns) are never reported."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "value": address_schema("The integer value to identify, as a decimal or 0x hex string (or an "
                                        "integer up to 2**53-1)."),
                "width": {"type": "integer", "enum": [1, 2, 4, 8],
                          "description": "Width in bytes to interpret the value at; default: every width that can "
                          "hold it."},
            },
            ["value"],
        ),
        impl=_identify_constant,
        data_schema=IDENTIFY_DATA,
    ),
]
