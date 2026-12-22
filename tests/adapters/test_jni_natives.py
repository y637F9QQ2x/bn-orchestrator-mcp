"""jni-natives adapter tests (need a jni-natives checkout: see the jni_registry fixture).

The ELF shared objects are bundled below as zlib-compressed, base64-encoded constants.  They are synthetic
(no compiler output, no third-party code) and were generated with the jni-natives test builder
``tests/elfgen.py`` of the plugin repository, ``make_library(record=...)``: a small aarch64 ELF shared
object with one ``JNINativeMethod`` table of three entries (add, echo, mix) relocated with Android packed
relocations (APS2 RELA, so the pointers exist only in the relocations and are found only through the
overlay).

* ``SO_RECORD``: ``make_library(record=True)`` -- the library also holds a ``[class name][table]`` data
  record naming ``com/example/jni/Native``, so the methods get that class, their JNI export names and
  origin ``record``.
* ``SO_PLAIN``: ``make_library(record=False)`` -- no data record, so the methods have no class and origin
  ``scan``.
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
import os
import time
import zlib
from types import SimpleNamespace

import pytest
from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REQUIRE_PLUGINS
from jsonschema import ValidationError

from bn_orchestrator import loader, plugins
from bn_orchestrator.adapters import jni_natives as adapter
from bn_orchestrator.adapters.base import NONE, RAW_BYTES, StrictValidator, ToolSpec
from bn_orchestrator.config import Config
from bn_orchestrator.manifest import validate_fragment
from bn_orchestrator.registry import Registry

SCAN = "jni-natives.scan_tables"
DESCRIPTOR = "jni-natives.parse_descriptor"
EXPORT = "jni-natives.decode_export"

SO_RECORD_SHA256 = "18a0348f1817ac6c63dbb52d432c44bd73819130961e467f209fb1a34056c1ce"
SO_RECORD = zlib.decompress(base64.b64decode("""
eNrt2b1Kw1AUB/Bz0w8CVfyYHB3bKegkuFRQIaXUYqdO7aUJbUqTlBJqJxU6+QZdhAy+g5PgIxR8AXFw8x1sLqe0t7V9APn/hvvPOeQkJOt5uC
pfG0LQXIpeaVERFWldkc4ozdfJvWnarG7oSfuLucxSTdWVTK/k0lw2uTjmfqznlMup0OcMnmvyXDPWs096zuek45Db6oTkeyPK23bBpny5K4fS
6smgbdWigRe0zwvrLcqXLgslaoW+5Y6k3++5VjfwrIqMvKFLVKrYjZugHEqHPL8fDiLXaUSd2SBtl3zWYfLnbvX+jur/fX9qy/MuqrXTHAnz8d
0Ym7EhTHNs7qrz41mofPm6V7mnzh/uPnH3RJ3f3I25G78ZBAAAAAAAAAAAAAAAAAAA/0mWc8L7+BzXR5wZzjuhr/s/uT6YrehpvsAnteNWdX3D
C38BgXVKaQ==
"""))

SO_PLAIN_SHA256 = "01645c0d27a9ef32b7e1c9e655783d1c38260c32a796dc50bc6bfdb8b7d12bd3"
SO_PLAIN = zlib.decompress(base64.b64decode("""
eNrt2U1Kw0AYBuB30h8iKv6sXLpMV0FXgpsKKqSUGuwB6tCENqVJSgm1KxW68gZuCl14B7e9gxcQF+68g2aY0qa1PYC8z2Le+T7mS0i283hVvT
aEwEwOb5hXQBmryjhDXu/Ts3ms5xjZxP58rrBQw13K/FIuzBXTzbHuT7I51eVUZOcMPefqOXeSzR6yOZuTnge/2Y4RBkNYjlNyYFU7ciDtroxa
dj3pB1HrvLTaglW5LFXQjEPbH8qw1/XtThTYNZkEAx+o1JzGTVSNpYcg7MX9xPcaSft3EJuln3WY/rnbbH9H9f8+n9vwvAu3froFYT5NjZE5MY
Rpjsxdtb6PhcrXzweVe2r91t1n3T1R69dYgIiIiIiIiIiIiIiIiIiI/pOizhd9Ibyt6yOdBZ33Inu9/6HrA+AOswt7qDttVTtrXvgDHO5FUA==
"""))


# ---------------------------------------------------------------------------
# fixtures and helpers
# ---------------------------------------------------------------------------


@pytest.fixture
def jni_registry(tmp_path):
    """A registry of exactly the jni-natives tools over the real plugin checkout.

    Like the go-recover fixture, this builds ``Registry(adapter.TOOLS, ...)`` rather than discovering every
    adapter, so the tests do not depend on sibling adapters.  A missing checkout skips the test (or fails it
    when BN_ORCH_REQUIRE_PLUGINS is set, as CI does).
    """

    def build(**overrides) -> Registry:
        manager = plugins.PluginManager(PLUGIN_ROOTS)
        if manager.package_dir("jni-natives") is None:
            message = "plugin checkout not found: jni-natives (set BN_EXTENSIONS_PATH)"
            if REQUIRE_PLUGINS:
                pytest.fail(message)
            pytest.skip(message)
        settings = dict(extension_paths=PLUGIN_ROOTS, allowed_roots=(FIXTURES_DIR, str(tmp_path)),
                        include_timing=False)
        settings.update(overrides)
        config = Config(**settings)
        plugins.configure(config.extension_paths)
        return Registry(adapter.TOOLS, config)

    return build


def write(tmp_path, name: str, data: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def code(result) -> str:
    assert result["ok"] is False and result["data"] is None
    return result["error"]["code"]


def validates(spec: ToolSpec, data) -> None:
    """The returned data matches the tool's declared data_schema (the registry enforces this too)."""
    try:
        StrictValidator(spec.data_schema).validate(data)
    except ValidationError as exc:  # pragma: no cover - only on a schema bug
        raise AssertionError(f"{spec.name} data does not match its data_schema: {exc.message}") from None


def stand_in(monkeypatch, **modules):
    """Replace the named jni-natives core modules; every other module stays real.

    Like the go-recover ``stand_in_recover`` helper, this patches ``plugins.import_core`` (which
    ``CallContext.import_core`` calls) so the adapter receives the given stand-in for the named
    modules and the real module for everything else.  Returns the real ``import_core``.
    """
    real_import = plugins.import_core

    def fake(plugin_id, pkg, module=""):
        if module in modules:
            return modules[module]
        return real_import(plugin_id, pkg, module)

    monkeypatch.setattr(plugins, "import_core", fake)
    return real_import


def scan_with(find_tables):
    """A ``scan`` stand-in with a custom ``find_tables`` but the real ``ScanCache`` and record scan.

    The adapter needs ``scan.ScanCache`` (built before the sweep) and ``scan.find_registration_records``
    even when the sweep itself is replaced, so both are kept real.
    """
    real = plugins.import_core("jni-natives", "jni_natives", "scan")
    return SimpleNamespace(ScanCache=real.ScanCache, find_tables=find_tables,
                           find_registration_records=real.find_registration_records)


# ---------------------------------------------------------------------------
# the specs and the manifest
# ---------------------------------------------------------------------------


def test_tool_specs_are_valid_and_documented():
    names = [spec.name for spec in adapter.TOOLS]
    assert names == [SCAN, DESCRIPTOR, EXPORT]
    for spec in adapter.TOOLS:
        assert isinstance(spec, ToolSpec) and spec.plugin == "jni-natives" and len(spec.name) <= 63
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) >= set(spec.data_schema.get("properties", {}))
        assert spec.input_schema["additionalProperties"] is False
        for argument in spec.input_schema["properties"].values():
            assert argument["description"].strip()
        expected = RAW_BYTES if spec.name == SCAN else NONE
        assert spec.requirement == expected
        assert spec.bn_sources == ()  # no bn_analysis tools here
    assert "path" in next(s for s in adapter.TOOLS if s.name == SCAN).input_schema["required"]
    assert adapter.PLUGIN_ID == "jni-natives" and adapter.PACKAGE == plugins.KNOWN_PLUGINS["jni-natives"]


def test_manifest_fragment_lists_exactly_the_tools():
    path = os.path.join(os.path.dirname(adapter.__file__), "..", "manifest", "jni-natives.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    fragment = validate_fragment(json.loads(raw.decode("utf-8")), "jni-natives.json")
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in adapter.TOOLS}
    assert fragment["source"] == {"repo": "y637F9QQ2x/jni-natives", "ref": "1.0.2"}


def test_missing_plugin_still_lists_the_tools(tmp_path):
    plugins.configure(())  # no plugin roots: the core cannot be imported
    registry = Registry(adapter.TOOLS, Config(allowed_roots=(str(tmp_path),), include_timing=False))
    path = write(tmp_path, "plain.so", SO_PLAIN)
    for name, arguments in (
        (SCAN, {"path": path}),
        (DESCRIPTOR, {"descriptor": "()V"}),
        (EXPORT, {"symbol": "Java_a_b"}),
    ):
        assert registry.get(name) is not None
        assert code(registry.dispatch(name, arguments)) == "plugin_unavailable", name


# ---------------------------------------------------------------------------
# scan_tables (raw_bytes) on the bundled ELF shared objects
# ---------------------------------------------------------------------------


def test_scan_tables_with_a_record(jni_registry, tmp_path):
    assert hashlib.sha256(SO_RECORD).hexdigest() == SO_RECORD_SHA256
    path = write(tmp_path, "record.so", SO_RECORD)
    result = jni_registry().dispatch(SCAN, {"path": path})
    data = ok(result)
    validates(next(s for s in adapter.TOOLS if s.name == SCAN), data)
    assert data["file"] == {"name": "record.so", "ptrsize": 8, "big_endian": False}
    assert len(data["tables"]) == 1
    table = data["tables"][0]
    assert table["address"] == "0xa000" and table["origin"] == "scan"
    assert [e["name"] for e in table["entries"]] == ["add", "echo", "mix"]
    assert table["entries"][0] == {"address": "0xa000", "name": "add", "signature": "(II)I",
                                   "function": "0x5000", "name_ptr": "0x120", "sig_ptr": "0x12d"}
    methods = {m["method"]: m for m in data["methods"]}
    assert set(methods) == {"add", "echo", "mix"}
    assert methods["add"]["class_name"] == "com/example/jni/Native"
    assert methods["add"]["origin"] == "record" and methods["add"]["entry"] == "0xa000"
    assert methods["add"]["jni_name"] == "Java_com_example_jni_Native_add"
    assert methods["add"]["prototype"] == (
        "jint Java_com_example_jni_Native_add(JNIEnv* env, jobject obj, jint arg1, jint arg2)")
    assert methods["add"]["shared"] is False and methods["add"]["external"] is False
    assert methods["add"]["fast"] is False and methods["add"]["thumb"] is False
    assert methods["mix"]["signature"] == "(JD)J"
    assert data["registration_records"] == [
        {"address": "0xa048", "class_name": "com/example/jni/Native", "table": "0xa000"}]
    assert data["conflicts"] == [] and data["truncated"] is False
    assert result["meta"]["truncated"] is False
    assert result["meta"]["inputs"][0]["sha256"] == SO_RECORD_SHA256


def test_scan_tables_without_a_record(jni_registry, tmp_path):
    path = write(tmp_path, "plain.so", SO_PLAIN)
    result = jni_registry().dispatch(SCAN, {"path": path})
    data = ok(result)
    validates(next(s for s in adapter.TOOLS if s.name == SCAN), data)
    assert all(m["class_name"] is None and m["jni_name"] is None and m["origin"] == "scan"
               for m in data["methods"])
    methods = {m["method"]: m for m in data["methods"]}
    assert methods["add"]["prototype"] == "jint add(JNIEnv* env, jobject obj, jint arg1, jint arg2)"
    assert methods["add"]["entry"] == "0xa000" and methods["add"]["function"] == "0x5000"
    assert data["registration_records"] == [] and len(data["tables"]) == 1


def test_scan_tables_honours_scan_ranges(jni_registry, tmp_path):
    path = write(tmp_path, "plain.so", SO_PLAIN)
    registry = jni_registry()
    excluded = ok(registry.dispatch(SCAN, {"path": path, "scan_ranges": [["0x0", "0x100"]]}))
    assert excluded["methods"] == [] and excluded["tables"] == []
    covered = ok(registry.dispatch(SCAN, {"path": path, "scan_ranges": [[0xA000, 0xB000]]}))
    assert len(covered["tables"]) == 1 and len(covered["methods"]) == 3


def test_scan_tables_reports_the_scan_cap(jni_registry, tmp_path):
    path = write(tmp_path, "plain.so", SO_PLAIN)
    result = jni_registry().dispatch(SCAN, {"path": path, "max_scan_bytes": 1})
    data = ok(result)
    assert data["truncated"] is True and result["meta"]["truncated"] is True
    assert any("stopped after" in note for note in data["notes"])
    assert any("cap" in warning for warning in result["warnings"])


def test_scan_tables_refuses_non_elf(jni_registry, tmp_path):
    registry = jni_registry()
    for name, content in (("x.pe", b"MZ" + bytes(62)), ("x.macho", b"\xcf\xfa\xed\xfe" + bytes(60))):
        path = write(tmp_path, name, content)
        assert code(registry.dispatch(SCAN, {"path": path})) == "unsupported_binary", name


def test_scan_tables_refuses_an_empty_file(jni_registry, tmp_path):
    path = write(tmp_path, "empty.so", b"")
    result = jni_registry().dispatch(SCAN, {"path": path})
    assert code(result) == "unsupported_binary"


def test_scan_tables_reports_a_truncated_elf(jni_registry, tmp_path):
    # a valid ELF magic and class, but the file is cut off inside the header: analysis_failed
    path = write(tmp_path, "cut.so", SO_PLAIN[:40])
    result = jni_registry().dispatch(SCAN, {"path": path})
    assert code(result) == "analysis_failed"


# ---------------------------------------------------------------------------
# parse_descriptor (none)
# ---------------------------------------------------------------------------


def test_parse_descriptor(jni_registry):
    registry = jni_registry()
    result = registry.dispatch(DESCRIPTOR, {"descriptor": "(Ljava/lang/String;I)V",
                                            "class_name": "com/example/Native", "method_name": "foo"})
    data = ok(result)
    validates(next(s for s in adapter.TOOLS if s.name == DESCRIPTOR), data)
    assert data["descriptor"] == "(Ljava/lang/String;I)V"
    assert data["params"] == ["Ljava/lang/String;", "I"] and data["ret"] == "V" and data["fast"] is False
    assert data["c_types"] == {"params": ["jstring", "jint"], "ret": "void"}
    assert data["prototype"] == (
        "void Java_com_example_Native_foo(JNIEnv* env, jobject obj, jstring arg1, jint arg2)")
    assert data["short_name"] == "Java_com_example_Native_foo"
    assert data["long_name"] == "Java_com_example_Native_foo__Ljava_lang_String_2I"


def test_parse_descriptor_without_a_class(jni_registry):
    data = ok(jni_registry().dispatch(DESCRIPTOR, {"descriptor": "(II)I"}))
    assert data["short_name"] is None and data["long_name"] is None
    assert data["prototype"] == "jint jni_function(JNIEnv* env, jobject obj, jint arg1, jint arg2)"


def test_parse_descriptor_fast_native_and_jlong_type(jni_registry):
    data = ok(jni_registry().dispatch(DESCRIPTOR, {"descriptor": "!(J)V", "jlong_type": "int64_t"}))
    assert data["fast"] is True and data["descriptor"] == "!(J)V"
    assert data["c_types"] == {"params": ["int64_t"], "ret": "void"}


def test_parse_descriptor_rejects_a_bad_descriptor(jni_registry):
    result = jni_registry().dispatch(DESCRIPTOR, {"descriptor": "not a descriptor"})
    assert code(result) == "invalid_input" and "method descriptor" in result["error"]["message"]


# ---------------------------------------------------------------------------
# decode_export (none)
# ---------------------------------------------------------------------------


def test_decode_export_short_and_long_names(jni_registry):
    registry = jni_registry()
    short = ok(registry.dispatch(EXPORT, {"symbol": "Java_com_example_Native_foo"}))
    validates(next(s for s in adapter.TOOLS if s.name == EXPORT), short)
    assert short["decoded"] == {"class_name": "com/example/Native", "method": "foo", "arg_descriptor": None}
    long = ok(registry.dispatch(EXPORT, {"symbol": "Java_com_example_Native_foo__Ljava_lang_String_2I"}))
    assert long["decoded"] == {"class_name": "com/example/Native", "method": "foo",
                               "arg_descriptor": "Ljava/lang/String;I"}


def test_decode_export_is_null_for_a_non_jni_name(jni_registry):
    data = ok(jni_registry().dispatch(EXPORT, {"symbol": "printf"}))
    assert data == {"symbol": "printf", "decoded": None}


def test_decode_export_macho_underscore(jni_registry):
    data = ok(jni_registry().dispatch(EXPORT, {"symbol": "_Java_a_b", "macho": True}))
    assert data["decoded"] == {"class_name": "a", "method": "b", "arg_descriptor": None}


# ---------------------------------------------------------------------------
# defensive branches (corrupt addresses, stand-in core)
# ---------------------------------------------------------------------------


def test_hex_wraps_an_out_of_range_address_without_a_call_context():
    # _hex called outside any dispatch: there is no context to warn, but a value beyond 2**64-1 (hostile
    # data) is still shown modulo 2**64 rather than crashing.
    assert adapter._hex(adapter.MAX_ADDRESS + 1) == "0x0"
    assert adapter._hex(adapter.MAX_ADDRESS + 1 + 0x5000) == "0x5000"
    # an in-range value is returned unchanged, with no wrapping
    assert adapter._hex(0x5000) == "0x5000"


def test_scan_tables_wraps_out_of_range_addresses(jni_registry, tmp_path, monkeypatch):
    # a corrupt file can make the core compute a function address outside 0 .. 2**64-1; the adapter shows it
    # modulo 2**64 and warns, inside a dispatch (where there is a call context to carry the warning).
    registry = jni_registry()
    path = write(tmp_path, "record.so", SO_RECORD)
    real = plugins.import_core("jni-natives", "jni_natives", "bind")
    huge = adapter.MAX_ADDRESS + 1 + 0x5000  # beyond 2**64-1

    def build_map(image, tables, **kwargs):
        nmap = real.build_map(image, tables, **kwargs)
        methods = tuple(dataclasses.replace(m, function=huge) if m.method == "add" else m
                        for m in nmap.methods)
        return dataclasses.replace(nmap, methods=methods)

    stand_in(monkeypatch, bind=SimpleNamespace(build_map=build_map))
    result = registry.dispatch(SCAN, {"path": path})
    data = ok(result)
    validates(next(s for s in adapter.TOOLS if s.name == SCAN), data)
    add = next(m for m in data["methods"] if m["method"] == "add")
    assert add["function"] == "0x5000"  # huge & (2**64 - 1)
    assert any("modulo 2**64" in warning for warning in result["warnings"])
    # the other methods are untouched and keep their real (in-range) addresses
    assert next(m for m in data["methods"] if m["method"] == "echo")["function"] == "0x5020"


def test_scan_tables_tolerates_unrenderable_prototypes(jni_registry, tmp_path, monkeypatch):
    # a method may have no prototype at all, or one whose render() rejects an empty return type; either way
    # the adapter reports a null prototype instead of raising.
    registry = jni_registry()
    path = write(tmp_path, "record.so", SO_RECORD)
    bind = plugins.import_core("jni-natives", "jni_natives", "bind")
    model = plugins.import_core("jni-natives", "jni_natives", "model")

    def build_map(image, tables, **kwargs):
        nmap = bind.build_map(image, tables, **kwargs)
        methods = []
        for method in nmap.methods:
            if method.method == "add":
                method = dataclasses.replace(method, prototype=None)  # no prototype to render
            elif method.method == "echo":
                # a prototype that keeps the function's own return type: render() raises ValueError here
                method = dataclasses.replace(method, prototype=model.Prototype(ret="", params=()))
            methods.append(method)
        return dataclasses.replace(nmap, methods=tuple(methods))

    stand_in(monkeypatch, bind=SimpleNamespace(build_map=build_map))
    data = ok(registry.dispatch(SCAN, {"path": path}))
    validates(next(s for s in adapter.TOOLS if s.name == SCAN), data)
    methods = {m["method"]: m for m in data["methods"]}
    assert methods["add"]["prototype"] is None  # prototype is None
    assert methods["echo"]["prototype"] is None  # render() raised ValueError
    assert methods["mix"]["prototype"] is not None  # an intact prototype still renders


def test_scan_tables_deduplicates_notes(jni_registry, tmp_path, monkeypatch):
    # the same diagnostic note can come from more than one source (the map, the cache, the relocation
    # summary); the adapter lists each note once.
    registry = jni_registry()
    path = write(tmp_path, "plain.so", SO_PLAIN)
    bind = plugins.import_core("jni-natives", "jni_natives", "bind")
    marker = "a note produced by two sources"

    def build_map(image, tables, **kwargs):
        nmap = bind.build_map(image, tables, **kwargs)
        return dataclasses.replace(nmap, notes=(marker, marker) + tuple(nmap.notes))

    stand_in(monkeypatch, bind=SimpleNamespace(build_map=build_map))
    data = ok(registry.dispatch(SCAN, {"path": path}))
    assert data["notes"].count(marker) == 1  # the duplicate was dropped


def test_scan_tables_refuses_a_zero_length_elf(jni_registry, tmp_path, monkeypatch):
    # a file that classifies as ELF yet holds no bytes (a defensive case the sniffer never produces for real
    # bytes): the size guard refuses it as unsupported before the core is imported.
    path = write(tmp_path, "empty.so", b"")
    real_sniff = loader.sniff_format
    monkeypatch.setattr(loader, "sniff_format",
                        lambda data: loader.FormatInfo(loader.FORMAT_ELF, {}) if not data else real_sniff(data))
    result = jni_registry().dispatch(SCAN, {"path": path})
    assert code(result) == "unsupported_binary"
    assert "is empty" in result["error"]["message"]


def test_scan_tables_cancellation_becomes_a_timeout(jni_registry, tmp_path, monkeypatch):
    # the core raises AnalysisCancelled once the call is past its deadline; the adapter reports the precise
    # reason (timeout), not a bare cancellation.
    registry = jni_registry()
    path = write(tmp_path, "plain.so", SO_PLAIN)
    errors = plugins.import_core("jni-natives", "jni_natives", "errors")

    def find_tables(image, ranges, **kwargs):
        should = kwargs.get("should_cancel")
        while should is None or not should():
            time.sleep(0.01)
        raise errors.AnalysisCancelled("cancelled")

    stand_in(monkeypatch, scan=scan_with(find_tables))
    result = registry.dispatch(SCAN, {"path": path}, deadline=time.monotonic() + 0.3)
    assert code(result) == "timeout"


def test_scan_tables_spurious_cancellation_is_an_internal_error(jni_registry, tmp_path, monkeypatch):
    # the core reports cancellation although the call was neither cancelled nor out of time: ctx.check() finds
    # nothing wrong, so the AnalysisCancelled is re-raised and surfaces as an internal defect, not a success.
    registry = jni_registry()
    path = write(tmp_path, "plain.so", SO_PLAIN)
    errors = plugins.import_core("jni-natives", "jni_natives", "errors")

    def find_tables(image, ranges, **kwargs):
        raise errors.AnalysisCancelled("cancelled although nothing asked it to stop")

    stand_in(monkeypatch, scan=scan_with(find_tables))
    result = registry.dispatch(SCAN, {"path": path})
    assert code(result) == "internal_error"


def test_scan_tables_core_limit_becomes_limit_exceeded(jni_registry, tmp_path, monkeypatch):
    # a core hard cap the output schema cannot bound (LimitError) maps to limit_exceeded, naming the limit.
    registry = jni_registry()
    path = write(tmp_path, "plain.so", SO_PLAIN)
    errors = plugins.import_core("jni-natives", "jni_natives", "errors")

    def find_tables(image, ranges, **kwargs):
        raise errors.LimitError("too many table entries", 0x40)

    stand_in(monkeypatch, scan=scan_with(find_tables))
    result = registry.dispatch(SCAN, {"path": path})
    assert code(result) == "limit_exceeded"
    assert "exceeds a core limit" in result["error"]["message"]


def test_scan_tables_unexpected_core_defect_becomes_analysis_failed(jni_registry, tmp_path, monkeypatch):
    # a hostile ELF can still trip a hardened core with a plain Python exception (here a LookupError); the
    # adapter turns it into analysis_failed and names the exception type rather than leaking an internal error.
    registry = jni_registry()
    path = write(tmp_path, "plain.so", SO_PLAIN)

    def find_tables(image, ranges, **kwargs):
        raise IndexError("list index out of range")

    stand_in(monkeypatch, scan=scan_with(find_tables))
    result = registry.dispatch(SCAN, {"path": path})
    assert code(result) == "analysis_failed"
    assert "could not be decoded" in result["error"]["message"]
    assert "IndexError" in result["error"]["message"]
