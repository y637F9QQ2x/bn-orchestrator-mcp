"""Adapter for the alpc-attribute-mask-trust plugin (ALPC Attribute Mask Trust Audit): bn_analysis and none tools.

An ``_ALPC_MESSAGE_ATTRIBUTES`` buffer carries two masks: AllocatedAttributes (what the buffer was sized for,
declared at NtAlpcCreatePort time) and ValidAttributes (which attributes the kernel marked present for this
message). The documented receive pattern tests ``ValidAttributes & ALPC_MESSAGE_<X>_ATTRIBUTE`` first, then
calls AlpcGetMessageAttribute and NULL-checks its result, before trusting the attribute. A server that trusts a
token, security, work-on-behalf or data-view attribute as caller identity or as a mapped section WITHOUT that
mask gate accepts an attribute whose presence was never verified (CWE-807, CWE-345, CWE-290). The plugin core
composes that judgement from Binary Ninja analysis facts and never parses raw bytes.

Three tools expose the core:

* ``alpc-attribute-mask-trust.audit`` (bn_analysis): the per-handler verdict from the attribute-consume
  inventory, the dominating ValidAttributes-test guards, and the create-port allowed-attribute mask
  (``core.maskcheck.audit``).
* ``alpc-attribute-mask-trust.classify_flags`` (none): classify supplied attribute-flag names into identity,
  trusted-section or other, with the severity and reason the plugin assigns each (``core.model.classify``).
* ``alpc-attribute-mask-trust.list_flags`` (none): the recognized attribute-flag reference table
  (``core.model.canonical_flags``).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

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
)

PLUGIN_ID = "alpc-attribute-mask-trust"
PACKAGE = "alpc_attribute_mask_trust"

#: Bounds sized for what a model relays in one call, far below the core's own 100,000 caps
#: (attrsites.MAX_SITES, maskcheck.MAX_GUARDS, model.MAX_MASK_ENTRIES); the core still re-caps and records
#: "at least N", and a verdict is withheld (indeterminate) rather than reported wrong when a cap truncates data.
MAX_SITES = 5_000
MAX_GUARDS = 5_000
MAX_MASK_ENTRIES = 256
#: Most attribute-flag names classify_flags labels in one call.
MAX_FLAGS = 1_000
#: Longest identifier (flag name, consume role, api name, handler label) accepted.
MAX_NAME_CHARS = 1_024
#: Upper bound on the fixed flag reference table and on the sorted allowed-attribute mask (7 flags today).
MAX_KNOWN_FLAGS = 16

#: Handler verdicts (alpc_attribute_mask_trust.core.maskcheck).
VERDICTS = ["attribute-mask-untrusted", "mask-validated", "no-trusted-attribute-consume", "indeterminate-truncated"]
#: Per-site verdicts (alpc_attribute_mask_trust.core.maskcheck).
SITE_VERDICTS = ["trusted-without-mask-gate", "consumed-outside-allowed-mask", "mask-gated",
                 "null-return-guarded", "not-a-trust-consumer"]
#: Trust categories (alpc_attribute_mask_trust.core.model).
CATEGORIES = ["identity", "trusted_section", "other"]

# ---------------------------------------------------------------------------
# schemas
# ---------------------------------------------------------------------------

_ADDR_OUT = {"type": ["string", "null"]}
_STR = {"type": "string"}
_BIT_OUT = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}

PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
}

SITE_ITEM = object_schema(
    {
        "flag": {
            "type": "string",
            "minLength": 1,
            "maxLength": MAX_NAME_CHARS,
            "description": "The ALPC message-attribute flag consumed at this site: a trusted consumer such as "
            "token, security, view or work_on_behalf, or a non-trust attribute such as context, handle or "
            "direct. The ALPC_MESSAGE_*_ATTRIBUTE constant and many spellings are accepted (see list_flags).",
        },
        "addr": address_schema("Address of the consume site (optional). From bn_xrefs / decompile_function."),
        "mask_tested": {
            "type": "boolean",
            "description": "Optional: the explicit per-site result of a dominating ValidAttributes & flag test. "
            "True when a dominating mask test was proven for THIS site, False when it was proven absent. Omit it "
            "to let the correlated mask_guards decide. An explicit False is authoritative (the site is not gated "
            "even if a same-flag guard exists elsewhere).",
        },
        "honors_null": {
            "type": "boolean",
            "description": "Optional: true when the consumer NULL-checks the AlpcGetMessageAttribute result "
            "(some builds return NULL when the bit is clear in ValidAttributes) before trusting the attribute.",
        },
        "trusted": {
            "type": "boolean",
            "description": "Optional: true when the attribute value feeds a trust decision (caller identity or a "
            "trusted mapped section). Omit it to default from the flag (identity/section flags are trusted "
            "unless consumed_as marks a non-trust use such as logged or copied).",
        },
        "consumed_as": {
            "type": "string",
            "maxLength": MAX_NAME_CHARS,
            "description": "Optional role the attribute is used in (identity, section, logged, copied, counted, "
            "...). A non-trust role (logged, copied, measured) marks the site as not a trust consumer.",
        },
        "via_api": {
            "type": "string",
            "maxLength": MAX_NAME_CHARS,
            "description": "Optional name of the getter the attribute is read through (default "
            "AlpcGetMessageAttribute).",
        },
    },
    ["flag"],
)

GUARD_ITEM = object_schema(
    {
        "flag": {
            "type": "string",
            "minLength": 1,
            "maxLength": MAX_NAME_CHARS,
            "description": "The attribute flag this ValidAttributes & flag test gates (token, security, view, "
            "work_on_behalf, ...).",
        },
        "addr": address_schema("Address of the mask test (optional). From bn_guards / decompile_function."),
        "dominates": {
            "type": "boolean",
            "description": "Optional: true (default) when this test dominates the consume site, so every path to "
            "the consumer passes through it (bn_dominators). A non-dominating test does not gate the consumer.",
        },
    },
    ["flag"],
)

ANALYSIS_SCHEMA = object_schema(
    {
        "attribute_sites": {
            "type": "array",
            "maxItems": MAX_SITES,
            "description": "The sites where one ALPC message attribute is read and consumed in this handler, one "
            "per entry. From Binary Ninja: for each AlpcGetMessageAttribute result, follow it to where it is used "
            "(bn_xrefs / decompile_function) and record {flag, addr, mask_tested, honors_null, trusted, "
            "consumed_as}. Optional; a handler with no attribute consume is clean.",
            "items": SITE_ITEM,
        },
        "mask_guards": {
            "type": "array",
            "maxItems": MAX_GUARDS,
            "description": "The ValidAttributes-mask tests found in the handler, one per entry, used to gate the "
            "consume sites by flag when a site reports no mask_tested result of its own. From Binary Ninja: for "
            "each ValidAttributes & flag test (bn_guards), record {flag, addr, dominates} where dominates comes "
            "from bn_dominators. Optional.",
            "items": GUARD_ITEM,
        },
        "create_port_allowed_mask": {
            "type": ["integer", "array"],
            "minimum": 0,
            "maximum": 0xFFFFFFFF,
            "maxItems": MAX_MASK_ENTRIES,
            "items": {"type": "string", "minLength": 1, "maxLength": MAX_NAME_CHARS},
            "description": "Optional: the allowed-attribute mask the port was created with at NtAlpcCreatePort, "
            "as a 32-bit AllocatedAttributes bitmask integer or a list of flag-name strings. A trusted attribute "
            "consumed outside this declared mask is flagged. Omit it when the create-port mask is unknown.",
        },
        "handler": {
            "type": "string",
            "minLength": 1,
            "maxLength": MAX_NAME_CHARS,
            "description": "Name of the handler the verdict is about (optional label). From bn_functions.",
        },
        "handler_addr": address_schema("Start address of the handler (optional label)."),
    },
    [],
    description="One ALPC server handler's attribute-consume inventory, the ValidAttributes-test guards and the "
    "create-port allowed-attribute mask, read from Binary Ninja.",
)

_FLAG_FIELDS = {
    "flag": {"type": "string", "description": "Canonical attribute-flag name (token, security, view, "
             "work_on_behalf, context, handle, direct, or the short display name of an unrecognized flag)."},
    "flag_constant": {"type": "string", "description": "The ALPC_MESSAGE_*_ATTRIBUTE constant name, or the "
                      "display name when the flag is unrecognized."},
    "category": {"enum": CATEGORIES, "description": "Trust category of the flag: identity, trusted_section or "
                 "other."},
    "severity": {"type": "integer", "minimum": 0, "maximum": 5, "description": "Strength of the trust tell, 1 "
                 "(weakest) to 5 (strongest); 0 for a non-trust (other) attribute."},
    "bit": {**_BIT_OUT, "description": "The documented ALPC_MESSAGE_*_ATTRIBUTE bit as a 0x hex string, or null "
            "for an unrecognized flag."},
    "is_trusted_consumer": {"type": "boolean", "description": "True when trusting this attribute is an identity "
                            "or trusted-section decision."},
    "detail": {"type": "string", "description": "One-sentence explanation of the flag and why it is or is not a "
               "trust consumer."},
}


def _page(item_schema: Dict[str, Any]) -> Dict[str, Any]:
    """A paginated envelope page (the {items, total, offset, limit, returned, truncated, next_offset} shape, as
    bn_orchestrator.envelope.page builds it) whose items follow ``item_schema``."""
    return {
        "type": "object",
        "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
        "properties": {
            "items": {"type": "array", "items": item_schema},
            "total": {"type": "integer", "minimum": 0, "description": "Total rows before paging."},
            "offset": {"type": "integer", "minimum": 0, "description": "Index of the first row in this page."},
            "limit": {"type": "integer", "minimum": 0, "description": "Page size requested."},
            "returned": {"type": "integer", "minimum": 0, "description": "Rows actually in this page."},
            "truncated": {"type": "boolean", "description": "True when this page does not hold every row."},
            "next_offset": {"type": ["integer", "null"], "minimum": 0,
                            "description": "Offset of the next page, or null when this page is the last."},
        },
    }


#: One untrusted attribute-read finding row (alpc_attribute_mask_trust adapter._finding_out).
_FINDING_OUT = {
    "type": "object",
    "required": ["flag", "flag_constant", "category", "severity", "addr", "via_api", "consumed_as",
                 "trusted_consumer", "mask_tested", "gated_by_guard", "honors_null", "in_allowed_mask",
                 "site_verdict", "site_summary"],
    "properties": {
        "flag": {"type": "string", "description": "Canonical attribute-flag name consumed at this site."},
        "flag_constant": {"type": "string", "description": "The ALPC_MESSAGE_*_ATTRIBUTE constant for the flag."},
        "category": {"enum": CATEGORIES, "description": "Trust category: identity, trusted_section or other."},
        "severity": {"type": "integer", "minimum": 0, "maximum": 5, "description": "Strength of the trust tell, "
                     "1 (weakest) to 5 (strongest); 0 for a non-trust attribute."},
        "addr": {**_ADDR_OUT, "description": "Address of the consume site as a 0x hex string, or null when the "
                 "site reported no address."},
        "via_api": {"type": "string", "description": "Getter the attribute is read through (default "
                    "AlpcGetMessageAttribute)."},
        "consumed_as": {"type": "string", "description": "Role the attribute is consumed in (identity, section, "
                        "logged, copied, ...)."},
        "trusted_consumer": {"type": "boolean", "description": "True when the attribute value feeds a trust "
                             "decision (caller identity or a trusted mapped section)."},
        "mask_tested": {"type": "boolean", "description": "True when a dominating ValidAttributes & flag test "
                        "gates this site (the site's own explicit result, else the correlated dominating guards)."},
        "gated_by_guard": {"type": "boolean", "description": "True when a dominating ValidAttributes guard for "
                           "this flag was found in the handler (the correlated-guard fallback result)."},
        "honors_null": {"type": "boolean", "description": "True when the consumer NULL-checks the "
                        "AlpcGetMessageAttribute result before trusting the attribute."},
        "in_allowed_mask": {"type": "boolean", "description": "True when the flag is within the port's declared "
                            "allowed-attribute mask (always true when the create-port mask is unknown)."},
        "site_verdict": {"enum": SITE_VERDICTS, "description": "Per-site verdict; a finding row is "
                         "trusted-without-mask-gate or consumed-outside-allowed-mask."},
        "site_summary": {"type": "string", "description": "One-line explanation of the per-site verdict."},
    },
}

#: One classify_flags classification row (input echo plus the classified-flag reference fields).
_CLASSIFY_ROW = {
    "type": "object",
    "required": ["input"] + sorted(_FLAG_FIELDS),
    "properties": {
        "input": {"type": "string", "description": "The flag name exactly as supplied by the caller."},
        **{name: dict(schema) for name, schema in _FLAG_FIELDS.items()},
    },
}

AUDIT_DATA_SCHEMA = {
    "type": "object",
    "required": ["handler", "handler_addr", "verdict", "summary", "confidence", "cwe", "flagged", "indeterminate",
                 "allowed_attribute_mask", "allowed_mask_known", "attribute_site_count", "trusted_consumer_count",
                 "finding_count", "attribute_sites_truncated", "mask_guards_truncated", "site_verdict_counts",
                 "untrusted_attribute_reads"],
    "properties": {
        "handler": _STR,
        "handler_addr": dict(_ADDR_OUT),
        "verdict": {"enum": VERDICTS},
        "summary": _STR,
        "confidence": {"enum": ["high", "medium", "low", "n/a", "indeterminate"],
                       "description": "Confidence of the handler verdict: high/medium/low for a fired or validated "
                       "call, n/a = no trusted-attribute consume, indeterminate = a core cap truncated the input."},
        "cwe": {"type": "array", "maxItems": 16, "items": _STR},
        "flagged": {"type": "boolean"},
        "indeterminate": {"type": "boolean"},
        "allowed_attribute_mask": {"type": "array", "maxItems": MAX_KNOWN_FLAGS, "items": _STR},
        "allowed_mask_known": {"type": "boolean"},
        "attribute_site_count": {"type": "integer", "minimum": 0},
        "trusted_consumer_count": {"type": "integer", "minimum": 0},
        "finding_count": {"type": "integer", "minimum": 0},
        "attribute_sites_truncated": {"type": "boolean"},
        "mask_guards_truncated": {"type": "boolean"},
        "site_verdict_counts": {
            "type": "object",
            "required": SITE_VERDICTS,
            "properties": {verdict: {"type": "integer", "minimum": 0} for verdict in SITE_VERDICTS},
        },
        "untrusted_attribute_reads": _page(_FINDING_OUT),
    },
}

CLASSIFY_FLAGS_DATA_SCHEMA = {
    "type": "object",
    "required": ["classified", "identity_count", "section_count", "other_count"],
    "properties": {
        "classified": _page(_CLASSIFY_ROW),
        "identity_count": {"type": "integer", "minimum": 0},
        "section_count": {"type": "integer", "minimum": 0},
        "other_count": {"type": "integer", "minimum": 0},
    },
}

LIST_FLAGS_DATA_SCHEMA = {
    "type": "object",
    "required": ["category", "count", "flags"],
    "properties": {
        "category": {"enum": ["all", "identity", "trusted_section"]},
        "count": {"type": "integer", "minimum": 0},
        "flags": {
            "type": "array",
            "maxItems": MAX_KNOWN_FLAGS,
            "items": {"type": "object", "required": sorted(_FLAG_FIELDS), "properties": dict(_FLAG_FIELDS)},
        },
    },
}

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _hex(value: Optional[int]) -> Optional[str]:
    return None if value is None else hex_address(value)


def _hex_bit(bit: int) -> Optional[str]:
    """The documented attribute bit as a 0x hex string, or null for an unrecognized flag (bit 0)."""
    return f"0x{bit:x}" if bit else None


def _flag_ref(flag: Any) -> Dict[str, Any]:
    """One classified :class:`AttributeFlag` curated as output."""
    return {
        "flag": flag.kind,
        "flag_constant": flag.label,
        "category": flag.category,
        "severity": flag.severity,
        "bit": _hex_bit(flag.bit),
        "is_trusted_consumer": flag.is_trusted_consumer,
        "detail": flag.detail,
    }


def _finding_out(entry: Any, report_mod: Any) -> Dict[str, Any]:
    """One attribute-consume site result curated as output."""
    site = entry.site
    return {
        "flag": site.flag.kind,
        "flag_constant": site.flag.label,
        "category": site.flag.category,
        "severity": site.flag.severity,
        "addr": _hex(site.addr),
        "via_api": site.via_api,
        "consumed_as": site.consumed_as,
        "trusted_consumer": site.trusted,
        "mask_tested": entry.gated,
        "gated_by_guard": entry.guard_gated,
        "honors_null": site.honors_null,
        "in_allowed_mask": entry.in_allowed,
        "site_verdict": entry.verdict,
        "site_summary": report_mod.site_summary(entry.verdict),
    }


# ---------------------------------------------------------------------------
# alpc-attribute-mask-trust.audit
# ---------------------------------------------------------------------------


def _audit(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    maskcheck = ctx.import_core(PLUGIN_ID, PACKAGE, "maskcheck")
    report_mod = ctx.import_core(PLUGIN_ID, PACKAGE, "report")
    try:
        result = maskcheck.audit(args["analysis"], should_cancel=ctx.should_stop)
    except maskcheck.AnalysisCancelled:
        ctx.check()  # raises the precise error: timeout or cancelled
        raise
    except maskcheck.ParseError as exc:  # the caller supplied inconsistent facts; never analysis_failed
        raise InputError(f"the supplied handler facts are malformed: {exc}") from None

    inventory = result.inventory
    counts = {verdict: 0 for verdict in SITE_VERDICTS}
    for entry in result.site_results:
        counts[entry.verdict] = counts.get(entry.verdict, 0) + 1
    if inventory.truncated:
        ctx.mark_truncated("the attribute-site list was truncated by the core's site cap, so a trusted consumer "
                           "could sit past the cap and go unseen")
    if result.guards_truncated:
        ctx.mark_truncated("the mask-guard list was truncated by the core's guard cap, so a dominating "
                           "ValidAttributes test could sit past the cap and go unseen")
    findings = [_finding_out(entry, report_mod) for entry in result.findings]
    data = {
        "handler": result.handler,
        "handler_addr": _hex(result.handler_addr),
        "verdict": result.verdict,
        "summary": report_mod.audit_summary(result.verdict),
        "confidence": result.confidence,
        "cwe": list(result.cwe),
        "flagged": result.flagged,
        "indeterminate": result.indeterminate,
        "allowed_attribute_mask": sorted(result.allowed_flags),
        "allowed_mask_known": result.allowed_mask_known,
        "attribute_site_count": inventory.total_sites,
        "trusted_consumer_count": len(inventory.trusted_sites),
        "finding_count": len(result.findings),
        "attribute_sites_truncated": inventory.truncated,
        "mask_guards_truncated": result.guards_truncated,
        "site_verdict_counts": counts,
        "untrusted_attribute_reads": ctx.page(findings, args["offset"], args["limit"]),
    }
    return ToolResult(data, warnings=list(result.warnings))


# ---------------------------------------------------------------------------
# alpc-attribute-mask-trust.classify_flags
# ---------------------------------------------------------------------------


def _classify_flags(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    model = ctx.import_core(PLUGIN_ID, PACKAGE, "model")
    classified: List[Dict[str, Any]] = []
    counts = {category: 0 for category in CATEGORIES}
    for index, raw in enumerate(args["flags"]):
        if index % 1024 == 0:
            ctx.check()
        flag = model.classify(raw)
        counts[flag.category] = counts.get(flag.category, 0) + 1
        classified.append({"input": raw, **_flag_ref(flag)})
    return {
        "classified": ctx.page(classified, args["offset"], args["limit"]),
        "identity_count": counts["identity"],
        "section_count": counts["trusted_section"],
        "other_count": counts["other"],
    }


# ---------------------------------------------------------------------------
# alpc-attribute-mask-trust.list_flags
# ---------------------------------------------------------------------------


def _list_flags(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    model = ctx.import_core(PLUGIN_ID, PACKAGE, "model")
    category = args["category"]
    if category == "identity":
        flags = model.identity_flags()
    elif category == "trusted_section":
        flags = model.section_flags()
    else:
        flags = model.canonical_flags()
    rows = [_flag_ref(flag) for flag in flags]
    return {"category": category, "count": len(rows), "flags": rows}


# ---------------------------------------------------------------------------
# tools
# ---------------------------------------------------------------------------

TOOLS = [
    define_tool(
        name="alpc-attribute-mask-trust.audit",
        title="Audit ALPC attribute-mask trust in a message-attribute handler",
        description=(
            "Decide whether an ALPC server handler trusts a message attribute (a token, security, "
            "work-on-behalf or data-view attribute) as caller identity or as a mapped section WITHOUT a "
            "dominating ValidAttributes mask test and without honoring a NULL getter return, or outside the "
            "port's declared allowed-attribute mask - the attribute-mask-trust tell (CWE-807, CWE-345, CWE-290). "
            "Takes the attribute-consume inventory, the ValidAttributes-test guards and the create-port allowed "
            "mask, all from Binary Ninja. Returns the verdict (attribute-mask-untrusted, mask-validated, "
            "no-trusted-attribute-consume or indeterminate-truncated), the untrusted attribute reads, the "
            "per-site-verdict counts and the allowed mask. The verdict is relative to the supplied data: sites or "
            "guards missing from the inventory can hide a finding or a gate."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["decompile_function", "bn_callees", "bn_xrefs", "bn_dominators", "bn_guards",
                    "bn_backward_slice"],
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                "offset": offset_schema("Index of the first untrusted attribute read to return."),
                "limit": limit_schema(100, 1000, "Most untrusted attribute reads to return (default 100)."),
            },
            ["analysis"],
        ),
        impl=_audit,
        data_schema=AUDIT_DATA_SCHEMA,
    ),
    define_tool(
        name="alpc-attribute-mask-trust.classify_flags",
        title="Classify ALPC message-attribute flag names by trust category",
        description=(
            "Classify supplied ALPC message-attribute flag names into identity (token, security, "
            "work-on-behalf), trusted_section (data view) or other (context, handle, direct), with the documented "
            "ALPC_MESSAGE_*_ATTRIBUTE constant, the bit value, the severity (1 weakest tell to 5 strongest) and "
            "the reason each is or is not a trust consumer. The ALPC_MESSAGE_*_ATTRIBUTE constants and many "
            "spellings are accepted; an unrecognized name is reported as other. Returns a page of classifications "
            "and the identity/section/other counts."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "flags": {
                    "type": "array",
                    "maxItems": MAX_FLAGS,
                    "description": "The attribute-flag names to classify (for example token, "
                    "ALPC_MESSAGE_SECURITY_ATTRIBUTE, data_view, context, a raw spelling).",
                    "items": {"type": "string", "minLength": 1, "maxLength": MAX_NAME_CHARS},
                },
                "offset": offset_schema("Index of the first classification to return."),
                "limit": limit_schema(100, 1000, "Most classifications to return (default 100)."),
            },
            ["flags"],
        ),
        impl=_classify_flags,
        data_schema=CLASSIFY_FLAGS_DATA_SCHEMA,
    ),
    define_tool(
        name="alpc-attribute-mask-trust.list_flags",
        title="List the recognized ALPC message-attribute flags",
        description=(
            "List the ALPC message-attribute flags the plugin recognizes - the reference table behind the "
            "classification and the audit: the canonical name, the ALPC_MESSAGE_*_ATTRIBUTE constant, the trust "
            "category, the documented bit value, the severity and the reason each is or is not consumed as a "
            "caller identity or a trusted section. Filter to identity or trusted-section flags, or list all."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "category": {
                    "enum": ["all", "identity", "trusted_section"],
                    "default": "all",
                    "description": "Which flags to list: all (default), only identity flags, or only the "
                    "trusted-section flag.",
                },
            },
            [],
        ),
        impl=_list_flags,
        data_schema=LIST_FLAGS_DATA_SCHEMA,
    ),
]
