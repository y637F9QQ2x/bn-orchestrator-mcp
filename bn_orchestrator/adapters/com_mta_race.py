"""Adapter for the com-mta-race plugin (COM MTA Shared-State Race Finder): a bn_analysis tool and a none tool.

The plugin finds the places where two threads of a multithreaded apartment (MTA)
can race on the shared ``this`` state of an in-process COM object: pairs of
methods that touch the same ``this + offset`` member where at least one side
writes it unsynchronised.  The plugin reads a live Binary Ninja view, groups
functions into candidate coclasses by the type of their ``this`` pointer, walks
each method's High Level IL for the loads and stores of ``this`` members (and
whether a lock dominates each one), and runs its pure core on the result.  The
orchestrator has no Binary Ninja, so the caller supplies that per-method member
data in the ``analysis`` argument (as a Binary Ninja MCP server exposes IL and
types) and the adapter runs the same core on it.  Nothing is derived from file
bytes: the tool never disassembles, lifts or decompiles anything itself.

Tools:

* ``com-mta-race.find_races`` (bn_analysis) -- ``core.report.analyze``: for one
  coclass, the racing method pairs (ranked, paginated), the unsynchronised
  read-modify-writes, and the MTA-concurrency decision drawn from the registered
  ThreadingModel.
* ``com-mta-race.classify_model`` (none) -- ``core.apartment.classify_threading_model``:
  decide from a ThreadingModel string alone whether COM can run the object on
  several MTA threads at once (so a shared-state race is possible), for fast
  triage before the per-method IL is gathered.
"""

from __future__ import annotations

from typing import Any, Dict, List

from ..errors import InputError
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

PLUGIN_ID = "com-mta-race"
PACKAGE = "com_mta_race"

# Limits of the core (com_mta_race.core.model / core.pairs) the schemas and outputs mirror.
MAX_METHODS = 4096  # core.model.MAX_METHODS: methods kept for one coclass
MAX_MEMBERS_PER_METHOD = 8192  # core.model.MAX_MEMBERS_PER_METHOD
MAX_NAME_LENGTH = 1024  # core.model.MAX_NAME_LENGTH
MAX_SEQ = (1 << 32) - 1  # core.model.MAX_SEQ

# Output cap for the second list that grows with the input (pairs is the paginated one). Every cut is
# reported through meta.truncated and an "at least N" warning, so nothing is dropped silently.
MAX_RMW_LISTED = 20000

# Accepted spellings of an access operation (the core's normalize._OP_ALIASES), lower-cased before lookup.
_OP_CANON = {
    "load": "load", "read": "load", "get": "load", "r": "load",
    "store": "store", "write": "store", "set": "store", "w": "store",
}

BN_SOURCES = ("bn_functions", "get_il", "bn_decompile", "get_type_info")

# ---------------------------------------------------------------------------
# input schema
# ---------------------------------------------------------------------------

_MEMBER_SCHEMA = object_schema(
    {
        "offset": address_schema(
            "Byte offset of the touched member inside the object (the 'offset' of a this+offset access in the "
            "method's High Level IL, from get_il / bn_decompile)."
        ),
        "op": {
            "type": "string",
            "maxLength": 16,
            "description": "'load' (a read of the member) or 'store' (a write); the spellings read/get/r and "
            "write/set/w are also accepted. Case and surrounding whitespace are ignored.",
        },
        "dominated_by_lock": {
            "type": "boolean",
            "description": "Whether a synchronisation primitive dominates this access on its path (you decide this, "
            "for example from the dominator tree). Default false. An unnamed dominating lock is trusted; name it "
            "in 'lock' to have it classified.",
        },
        "lock": {
            "type": "string",
            "maxLength": MAX_NAME_LENGTH,
            "description": "Name of the dominating synchronisation primitive, when known (EnterCriticalSection, "
            "AcquireSRWLockExclusive, ...); empty when none or unknown. An unrecognised name with dominated_by_lock "
            "set is still trusted as a lock.",
        },
        "atomic": {
            "type": "boolean",
            "description": "Whether the access is carried out by an interlocked (lock-free atomic) operation, which "
            "is race-safe on its own. Default false.",
        },
        "seq": {
            "type": "integer",
            "minimum": 0,
            "maximum": MAX_SEQ,
            "description": "Access order within the method (0, 1, 2, ... in High Level IL evaluation order); it "
            "tells a read-then-write apart from a write-then-read. Default: the member's position in this list.",
        },
    },
    ["offset", "op"],
)

_METHOD_SCHEMA = object_schema(
    {
        "name": {
            "type": "string",
            "minLength": 1,
            "maxLength": MAX_NAME_LENGTH,
            "description": "Method name (the function's symbol short name from bn_functions); single line.",
        },
        "members": {
            "type": "array",
            "maxItems": MAX_MEMBERS_PER_METHOD,
            "description": "Every load or store this method makes on a this+offset member, in IL evaluation order. "
            "From Binary Ninja: decompile the method (get_il / bn_decompile) and, for each access to the first "
            "(this) parameter's members, add {offset, op, dominated_by_lock, lock, atomic, seq}.",
            "items": _MEMBER_SCHEMA,
        },
    },
    ["name", "members"],
)

ANALYSIS_SCHEMA = object_schema(
    {
        "coclass": {
            "type": "string",
            "minLength": 1,
            "maxLength": MAX_NAME_LENGTH,
            "description": "Display name of the coclass (the this-pointer structure type from get_type_info, for "
            "example CSomeObject). Optional; a generic name is used when absent.",
        },
        "threading_model": {
            "type": "string",
            "maxLength": MAX_NAME_LENGTH,
            "description": "The registered ThreadingModel string (Both, Free, Neutral, Apartment, Single, Main, "
            "STA); empty means the legacy single-threaded default. Not from Binary Ninja: read it from the "
            "InprocServer32 registration or the component manifest. It decides whether an MTA race is possible.",
        },
        "methods": {
            "type": "array",
            "maxItems": MAX_METHODS,
            "description": "The coclass's methods and the this+offset member accesses of each. From Binary Ninja: "
            "enumerate the methods (bn_functions or the vtable) and decompile each (get_il / bn_decompile).",
            "items": _METHOD_SCHEMA,
        },
    },
    ["methods"],
    description="One coclass's methods and their this+offset member accesses, obtained from Binary Ninja.",
)

# ---------------------------------------------------------------------------
# output schema
# ---------------------------------------------------------------------------

_HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}

APARTMENT_OUT = {
    "type": "object",
    "required": ["model", "normalized", "concurrent", "recognized", "rationale"],
    "properties": {
        "model": {"type": "string"},
        "normalized": {"type": "string"},
        "concurrent": {"type": "boolean"},
        "recognized": {"type": "boolean"},
        "rationale": {"type": "string"},
    },
}

_PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
    "properties": {
        "items": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["method_a", "method_b", "offset", "reflexive", "severity", "access_kind",
                             "read_modify_write", "rationale"],
                "properties": {
                    "method_a": {"type": "string"},
                    "method_b": {"type": "string"},
                    "offset": _HEX,
                    "reflexive": {"type": "boolean"},
                    "severity": {"enum": ["high", "medium", "low"]},
                    "access_kind": {"enum": ["write-write", "read-write"]},
                    "read_modify_write": {"type": "boolean"},
                    "rationale": {"type": "string"},
                },
            },
        },
    },
}

_RMW_OUT = {
    "type": "object",
    "required": ["method", "offset", "load_seq", "store_seq"],
    "properties": {
        "method": {"type": "string"},
        "offset": _HEX,
        "load_seq": {"type": "integer", "minimum": 0},
        "store_seq": {"type": "integer", "minimum": 0},
    },
}

FIND_DATA_SCHEMA = {
    "type": "object",
    "required": ["coclass", "apartment", "method_count", "member_count", "race_count", "high_severity",
                 "pairs", "read_modify_writes", "summary"],
    "properties": {
        "coclass": {"type": "string"},
        "apartment": APARTMENT_OUT,
        "method_count": {"type": "integer", "minimum": 0},
        "member_count": {"type": "integer", "minimum": 0},
        "race_count": {"type": "integer", "minimum": 0},
        "high_severity": {"type": "integer", "minimum": 0},
        "pairs": _PAGE,
        "read_modify_writes": {"type": "array", "maxItems": MAX_RMW_LISTED, "items": _RMW_OUT},
        "summary": {"type": "string"},
    },
}

CLASSIFY_DATA_SCHEMA = dict(APARTMENT_OUT)

# ---------------------------------------------------------------------------
# com-mta-race.find_races
# ---------------------------------------------------------------------------


def _canon_op(value: str, where: str) -> str:
    """The canonical access operation ('load' or 'store') for a payload op, or an input error."""
    canon = _OP_CANON.get(value.strip().lower())
    if canon is None:
        raise InputError(
            f"{where}: op must name a read (load/read/get/r) or a write (store/write/set/w), not "
            f"{value!r}",
            details={"path": where},
        )
    return canon


def _build_payload(analysis: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    """Turn the supplied analysis into the core's payload dict, converting offsets to integers.

    Offsets are validated and converted here (the core takes plain integers); an
    offset or op the core would reject becomes an ``invalid_input`` naming the
    JSON path, rather than a silently dropped member.
    """
    methods: List[Dict[str, Any]] = []
    for method_index, method in enumerate(analysis["methods"]):
        if method_index % 256 == 0:
            ctx.check()
        members: List[Dict[str, Any]] = []
        for member_index, member in enumerate(method["members"]):
            where = f"$.analysis.methods[{method_index}].members[{member_index}]"
            built: Dict[str, Any] = {
                "offset": parse_address(member["offset"], f"{where}.offset"),
                "op": _canon_op(member["op"], where),
            }
            for key in ("dominated_by_lock", "lock", "atomic", "seq"):
                if key in member:
                    built[key] = member[key]
            members.append(built)
        methods.append({"name": method["name"], "members": members})
    return {
        "coclass": analysis.get("coclass", ""),
        "threading_model": analysis.get("threading_model", ""),
        "methods": methods,
    }


def _apartment_out(apartment: Any) -> Dict[str, Any]:
    return {
        "model": apartment.model.strip(),
        "normalized": apartment.normalized,
        "concurrent": bool(apartment.concurrent),
        "recognized": bool(apartment.recognized),
        "rationale": apartment.rationale,
    }


def _find_races(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    report_module = ctx.import_core(PLUGIN_ID, PACKAGE, "report")
    errors_module = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    payload = _build_payload(args["analysis"], ctx)
    ctx.check()
    try:
        report = report_module.analyze(payload)
    except errors_module.ParseError as exc:
        raise InputError(f"the supplied coclass data is malformed: {exc}") from None
    apartment = report.apartment
    pairs = [
        {
            "method_a": pair.method_a,
            "method_b": pair.method_b,
            "offset": hex_address(pair.offset),
            "reflexive": bool(pair.reflexive),
            "severity": pair.severity,
            "access_kind": pair.access_kind,
            "read_modify_write": bool(pair.rmw),
            "rationale": pair.rationale,
        }
        for pair in report.pairs
    ]
    rmw = [
        {
            "method": finding.method,
            "offset": hex_address(finding.offset),
            "load_seq": finding.load_seq,
            "store_seq": finding.store_seq,
        }
        for finding in report.rmw[:MAX_RMW_LISTED]
    ]
    if len(report.rmw) > MAX_RMW_LISTED:
        ctx.mark_truncated(
            f"only the first {MAX_RMW_LISTED} of at least {len(report.rmw)} unsynchronised read-modify-writes "
            "are listed"
        )
    if not apartment.concurrent:
        ctx.warn(
            "the registered ThreadingModel serialises this object (single-threaded apartment), so no MTA data "
            "race is possible here; any read-modify-writes listed are informational only"
        )
    elif not report.pairs:
        ctx.warn(
            "no racing method pairs were found in the supplied data; member accesses missing from it (indirect "
            "writes, accesses the IL walk did not resolve, or methods not supplied) can hide a real race"
        )
    data = {
        "coclass": report.coclass,
        "apartment": _apartment_out(apartment),
        "method_count": report.method_count,
        "member_count": report.member_count,
        "race_count": report.race_count,
        "high_severity": report.high_severity,
        "pairs": ctx.page(pairs, args["offset"], args["limit"]),
        "read_modify_writes": rmw,
        "summary": report.summary_line(),
    }
    return ToolResult(data, warnings=list(report.warnings))


# ---------------------------------------------------------------------------
# com-mta-race.classify_model
# ---------------------------------------------------------------------------


def _classify_model(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    apartment_module = ctx.import_core(PLUGIN_ID, PACKAGE, "apartment")
    apartment = apartment_module.classify_threading_model(args["model"])
    return _apartment_out(apartment)


# ---------------------------------------------------------------------------
# tools
# ---------------------------------------------------------------------------

TOOLS = [
    define_tool(
        name="com-mta-race.find_races",
        title="Find MTA shared-state races in a COM object",
        description=(
            "Find the method pairs of one in-process COM coclass that can race on its shared this+offset state, "
            "as the COM MTA Shared-State Race Finder plugin does: method pairs that touch the same member where at "
            "least one side writes it unsynchronised (ranked by severity, paginated), the unsynchronised "
            "read-modify-writes per method, and the MTA-concurrency decision drawn from the registered "
            "ThreadingModel (an object COM confines to a single-threaded apartment cannot suffer an MTA race). The "
            "member accesses, their lock dominance and their atomicity are supplied by the caller from Binary "
            "Ninja; results are only as complete as that data."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=BN_SOURCES,
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                "offset": offset_schema("Index of the first racing pair to return."),
                "limit": limit_schema(100, 1000, "Most racing pairs to return (default 100)."),
            },
            ["analysis"],
        ),
        impl=_find_races,
        data_schema=FIND_DATA_SCHEMA,
    ),
    define_tool(
        name="com-mta-race.classify_model",
        title="Classify a COM ThreadingModel for MTA concurrency",
        description=(
            "Decide from a registered ThreadingModel string alone whether COM can run an in-process object on "
            "several multithreaded-apartment (MTA) threads at once, so a shared-state data race is possible. Both, "
            "Free and Neutral are concurrent; Apartment, Single, Main and an empty model (the legacy "
            "single-threaded default) are serialised; an unrecognised value is treated as concurrent and flagged "
            "so a race is not hidden. Returns the decision and a plain-language rationale, for triage before the "
            "per-method IL is gathered for com-mta-race.find_races."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "model": {
                    "type": "string",
                    "maxLength": MAX_NAME_LENGTH,
                    "description": "The registered ThreadingModel string (Both, Free, Neutral, Apartment, Single, "
                    "Main, STA); empty means the legacy single-threaded default.",
                },
            },
            ["model"],
        ),
        impl=_classify_model,
        data_schema=CLASSIFY_DATA_SCHEMA,
    ),
]
