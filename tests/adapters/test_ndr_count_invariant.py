"""ndr-count-invariant adapter tests (need an ndr-count-invariant checkout: see the plugin_registry fixture)."""

from __future__ import annotations

import struct

PLUGIN = "ndr-count-invariant"
PACKAGE = "ndr_count_invariant"

#: RPC_SYNTAX_IDENTIFIER bytes for the NDR20 transfer syntax (the locator's anchor).
NDR20_SIGNATURE = (b"\x04\x5d\x88\x8a\xeb\x1c\xc9\x11\x9f\xe8\x08\x00\x2b\x10\x48\x60"
                   b"\x02\x00\x00\x00")

# A conformant struct (FC_CSTRUCT) whose embedded conformant array (FC_CARRAY, 8-byte element, a
# client-settable "normal" conformance) raises the size-multiply-wrap invariant; the struct inherits it.
CSTRUCT_INPUT = "17001000040000001b0008000000000008"
# A fixed array (FC_SMFARRAY): a record with no conformance/variance and therefore no findings.
FIXED_ARRAY_INPUT = "1d00040008"
# A truncated FC_CVARRAY opcode: the decoder reads past the end and the offset is skipped.
TRUNCATED_INPUT = "1c"


def build_rpc_pe() -> bytes:
    """A minimal PE32+ with one non-executable .data section holding one NDR20 RPC interface.

    Its format-string chain does not resolve (the pointers are zero), so the interface is located
    but reported as not decoded: enough to exercise the interface output without a full MIDL stub.
    """
    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)  # e_lfanew
    coff = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 0xF0, 0x2022)
    optional = struct.pack(
        "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
        0x20B, 14, 0, 0x200, 0, 0, 0x1000, 0x1000, 0x140000000, 0x1000, 0x200,
        6, 0, 0, 0, 6, 0, 0, 0x2000, 0x200, 0, 3, 0x8160, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
    ) + bytes(16 * 8)
    section = struct.pack(
        "<8sIIIIIIHHI",
        b".data", 0x200, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x40000040,  # INITIALIZED_DATA | READ (not executable)
    )
    headers = bytes(dos) + b"PE\0\0" + coff + optional + section
    assert len(optional) == 0xF0
    headers += bytes(0x200 - len(headers))
    body = bytearray(0x200)
    struct.pack_into("<I", body, 0, 0x44)  # RPC_SERVER_INTERFACE Length (within 0x3C..0x200)
    body[4:24] = bytes(range(1, 17)) + struct.pack("<HH", 1, 0)  # RPC_IF_ID: 16-byte UUID + version 1.0
    body[24:44] = NDR20_SIGNATURE  # transfer syntax at offset 24
    return headers + bytes(body)


def write_pe(tmp_path, content: bytes) -> str:
    path = tmp_path / "rpc.dll"
    path.write_bytes(content)
    return str(path)


# -- scan (raw_bytes) -------------------------------------------------------

def test_scan_locates_an_undecoded_interface(plugin_registry, tmp_path):
    path = write_pe(tmp_path, build_rpc_pe())
    result = plugin_registry(PLUGIN).dispatch(f"{PLUGIN}.scan", {"path": path})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["format"] == "pe" and data["bits"] == 64
    assert len(data["interfaces"]) == 1
    interface = data["interfaces"][0]
    assert interface["syntax"] == "NDR20" and interface["decoded"] is False
    assert interface["uuid"] == "04030201-0605-0807-090a-0b0c0d0e0f10"
    assert interface["version"] == "1.0" and interface["va"] == "0x140001000"
    assert interface["note"] and "could not be resolved" in interface["note"]
    assert data["findings"]["total"] == 0 and data["stats"]["ndr20"] == 1 and data["stats"]["ndr64"] == 0
    assert data["truncated"] is False and result["meta"]["truncated"] is False


def test_scan_accepts_scan_fallback_off(plugin_registry, tmp_path):
    path = write_pe(tmp_path, build_rpc_pe())
    result = plugin_registry(PLUGIN).dispatch(f"{PLUGIN}.scan", {"path": path, "scan_fallback": False})
    assert result["ok"] is True, result["error"]
    assert result["data"]["stats"]["interfaces"] == 1


def test_scan_refuses_other_formats(plugin_registry, tmp_path):
    registry = plugin_registry(PLUGIN)
    for name, content in (("x.elf", b"\x7fELF" + bytes(60)), ("dos.exe", b"MZ" + bytes(62))):
        path = tmp_path / name
        path.write_bytes(content)
        result = registry.dispatch(f"{PLUGIN}.scan", {"path": str(path)})
        assert result["error"]["code"] == "unsupported_binary", name


def test_scan_reports_a_damaged_pe(plugin_registry, tmp_path):
    # MZ with a PE signature (so the loader calls it a PE) but an unknown optional-header magic.
    data = bytearray(0x80)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x40)
    data[0x40:0x44] = b"PE\0\0"
    struct.pack_into("<H", data, 0x40 + 22, 0x200)  # SizeOfOptionalHeader so the magic is read
    path = tmp_path / "damaged.dll"
    path.write_bytes(bytes(data))
    result = plugin_registry(PLUGIN).dispatch(f"{PLUGIN}.scan", {"path": str(path)})
    assert result["error"]["code"] == "analysis_failed"
    assert "damaged.dll" in result["error"]["message"]


def test_scan_missing_plugin_still_lists_the_tool(registry, tiny_pe):
    assert registry.get(f"{PLUGIN}.scan") is not None
    result = registry.dispatch(f"{PLUGIN}.scan", {"path": tiny_pe})
    assert result["error"]["code"] == "plugin_unavailable"


# -- scan with a stand-in core (findings, pagination, cancellation) ---------

class StandInAnalyze:
    """Replaces core.analyze so the adapter's finding and cancellation branches run deterministically."""

    def __init__(self, options_cls, *, report=None, cancel_exc=None, on_call=None):
        self.AnalysisOptions = options_cls
        self._report = report
        self._cancel_exc = cancel_exc
        self._on_call = on_call

    def analyze_bytes(self, data, options, *, should_cancel=None):
        if self._on_call is not None:
            self._on_call()
        if self._cancel_exc is not None:
            raise self._cancel_exc
        return self._report


def _reals():
    from bn_orchestrator import plugins

    return (plugins.import_core(PLUGIN, PACKAGE, "analyze"),
            plugins.import_core(PLUGIN, PACKAGE, "errors"),
            plugins.import_core(PLUGIN, PACKAGE, "model"))


def _patch(monkeypatch, standin, real_errors):
    from bn_orchestrator import plugins

    original = plugins.import_core

    def fake(plugin_id, pkg, module=""):
        if module == "analyze":
            return standin
        if module == "errors":
            return real_errors
        return original(plugin_id, pkg, module)

    monkeypatch.setattr(plugins, "import_core", fake)


def _report_with_findings(model):
    findings = (
        model.Finding(invariant="size-multiply-wrap", severity="high", interface_uuid="u", proc_num=3,
                      param_index=2, type_fc="FC_CARRAY", type_offset=0x10, element_size=8, detail="wrap"),
        model.Finding(invariant="offset-mismatch", severity="medium", interface_uuid="", proc_num=0,
                      param_index=-1, type_fc="FC_BOGUS_ARRAY", type_offset=0x20, element_size=0, detail="mismatch"),
    )
    interface = model.Interface(uuid="u", version="1.0", syntax="NDR20", va=0x140001000, file_offset=0x200,
                                decoded=True, proc_count=5, note="")
    stats = {"interfaces": 1, "ndr20": 1, "ndr64": 0, "procedures": 5, "findings": 2,
             "by_invariant": {"size-multiply-wrap": 1, "offset-mismatch": 1}}
    return model.Report(format="pe", bits=64, interfaces=(interface,), findings=findings,
                        warnings=("heuristic result",), truncated=True, stats=stats)


def test_scan_maps_findings_from_a_stand_in(plugin_registry, monkeypatch, tiny_pe):
    registry = plugin_registry(PLUGIN)
    analyze, errors, model = _reals()
    _patch(monkeypatch, StandInAnalyze(analyze.AnalysisOptions, report=_report_with_findings(model)), errors)
    result = registry.dispatch(f"{PLUGIN}.scan", {"path": tiny_pe})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["interfaces"][0]["note"] is None  # empty note becomes null
    page = data["findings"]
    assert page["total"] == 2
    first, second = page["items"]
    assert first["param"] == 2 and first["interface"] == "u"
    assert second["param"] is None and second["interface"] is None  # -1 and "" become null
    assert data["truncated"] is True and result["meta"]["truncated"] is True
    assert data["stats"]["by_invariant"] == {"size-multiply-wrap": 1, "offset-mismatch": 1}
    assert "heuristic result" in result["warnings"]


def test_scan_pages_the_findings(plugin_registry, monkeypatch, tiny_pe):
    registry = plugin_registry(PLUGIN)
    analyze, errors, model = _reals()
    _patch(monkeypatch, StandInAnalyze(analyze.AnalysisOptions, report=_report_with_findings(model)), errors)
    result = registry.dispatch(f"{PLUGIN}.scan", {"path": tiny_pe, "limit": 1})
    page = result["data"]["findings"]
    assert page["returned"] == 1 and page["next_offset"] == 1 and page["total"] == 2
    assert result["meta"]["truncated"] is True


def test_scan_core_cancellation_becomes_cancelled(plugin_registry, monkeypatch, tiny_pe):
    import threading

    registry = plugin_registry(PLUGIN)
    analyze, errors, _ = _reals()
    event = threading.Event()
    standin = StandInAnalyze(analyze.AnalysisOptions, cancel_exc=errors.AnalysisCancelled("stopped"),
                             on_call=event.set)
    _patch(monkeypatch, standin, errors)
    result = registry.dispatch(f"{PLUGIN}.scan", {"path": tiny_pe}, cancel_event=event)
    assert result["error"]["code"] == "cancelled"


def test_scan_unexpected_cancellation_is_internal(plugin_registry, monkeypatch, tiny_pe):
    # analyze raises AnalysisCancelled but nothing cancelled the call: ctx.check() does not fire, so the
    # adapter re-raises and the contract contains it as internal_error.
    registry = plugin_registry(PLUGIN)
    analyze, errors, _ = _reals()
    standin = StandInAnalyze(analyze.AnalysisOptions, cancel_exc=errors.AnalysisCancelled("spurious"))
    _patch(monkeypatch, standin, errors)
    result = registry.dispatch(f"{PLUGIN}.scan", {"path": tiny_pe})
    assert result["error"]["code"] == "internal_error"


# -- decode_type_string (none) ----------------------------------------------

def decode(plugin_registry, type_string_hex, **arguments):
    arguments["type_string_hex"] = type_string_hex
    return plugin_registry(PLUGIN).dispatch(f"{PLUGIN}.decode_type_string", arguments)


def test_decode_struct_and_embedded_array(plugin_registry):
    result = decode(plugin_registry, CSTRUCT_INPUT)
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["record_count"] == 2 and data["robust"] is False
    assert data["finding_count"] == 2 and data["invariant_counts"] == {"size-multiply-wrap": 2}
    kinds = sorted(item["kind"] for item in data["records"]["items"])
    assert kinds == ["array", "struct"]
    array = next(item for item in data["records"]["items"] if item["kind"] == "array")
    assert array["element_size"] == 8 and array["conformance"] is not None
    assert array["findings"][0]["invariant"] == "size-multiply-wrap"


def test_decode_fixed_array_has_no_findings(plugin_registry):
    data = decode(plugin_registry, FIXED_ARRAY_INPUT)["data"]
    assert data["record_count"] == 1 and data["finding_count"] == 0
    record = data["records"]["items"][0]
    assert record["kind"] == "array" and record["conformance"] is None and record["variance"] is None
    assert record["findings"] == [] and record["element_size"] == 4


def test_decode_empty_input(plugin_registry):
    data = decode(plugin_registry, "")["data"]
    assert data["record_count"] == 0 and data["finding_count"] == 0
    assert data["records"]["total"] == 0


def test_decode_skips_a_truncated_opcode(plugin_registry):
    data = decode(plugin_registry, TRUNCATED_INPUT)["data"]
    assert data["record_count"] == 0


def test_decode_robust_flag_is_echoed(plugin_registry):
    result = decode(plugin_registry, FIXED_ARRAY_INPUT, robust=True)
    assert result["ok"] is True, result["error"]
    assert result["data"]["robust"] is True


def test_decode_pages_the_records(plugin_registry):
    result = decode(plugin_registry, CSTRUCT_INPUT, limit=1)
    page = result["data"]["records"]
    assert page["returned"] == 1 and page["total"] == 2 and page["next_offset"] == 1
    assert result["meta"]["truncated"] is True


def test_decode_caps_the_records(plugin_registry):
    from bn_orchestrator.adapters import ndr_count_invariant as adapter

    result = decode(plugin_registry, "1b" * (adapter.MAX_RECORDS + 200))
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["record_count"] == adapter.MAX_RECORDS
    assert result["meta"]["truncated"] is True
    assert any("record cap" in warning for warning in result["warnings"])


def test_decode_rejects_odd_hex(plugin_registry):
    result = decode(plugin_registry, "1b0")
    assert result["error"]["code"] == "invalid_input"


class StandInFmt:
    """A stand-in core.fmt whose TypeDecoder hits a work cap, so the LimitError branch runs deterministically."""

    def __init__(self, real_fmt):
        self.LimitError = real_fmt.LimitError
        self.ParseError = real_fmt.ParseError
        self.scan_records = lambda data, robust: iter([0])
        limit_error = real_fmt.LimitError

        class _TypeDecoder:
            def __init__(self, data, robust):
                self.counted = []

            def decode(self, offset, depth=0):
                raise limit_error("type nesting too deep", offset)

        self.TypeDecoder = _TypeDecoder


def test_decode_work_cap_is_reported(plugin_registry, monkeypatch):
    from bn_orchestrator import plugins

    registry = plugin_registry(PLUGIN)
    real_fmt = plugins.import_core(PLUGIN, PACKAGE, "fmt")
    real_invariants = plugins.import_core(PLUGIN, PACKAGE, "invariants")
    standin = StandInFmt(real_fmt)
    original = plugins.import_core

    def fake(plugin_id, pkg, module=""):
        if module == "fmt":
            return standin
        if module == "invariants":
            return real_invariants
        return original(plugin_id, pkg, module)

    monkeypatch.setattr(plugins, "import_core", fake)
    result = registry.dispatch(f"{PLUGIN}.decode_type_string", {"type_string_hex": CSTRUCT_INPUT})
    assert result["ok"] is True, result["error"]
    assert result["data"]["record_count"] == 0
    assert result["meta"]["truncated"] is True
    assert any("work cap" in warning for warning in result["warnings"])


def test_decode_missing_plugin_still_lists_the_tool(registry):
    assert registry.get(f"{PLUGIN}.decode_type_string") is not None
    result = registry.dispatch(f"{PLUGIN}.decode_type_string", {"type_string_hex": CSTRUCT_INPUT})
    assert result["error"]["code"] == "plugin_unavailable"
