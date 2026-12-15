"""The secure loader: path syntax, policy, file-type checks, reading and format sniffing."""

from __future__ import annotations

import errno
import hashlib
import io
import os
import random
import stat
import struct
import sys

import pytest

from bn_orchestrator import loader
from bn_orchestrator.errors import (
    AccessDeniedError,
    InputError,
    InternalError,
    InvalidPathError,
    LimitExceededError,
    MissingFileError,
    UnsupportedBinaryError,
)
from bn_orchestrator.loader import (
    FORMAT_ELF,
    FORMAT_EMPTY,
    FORMAT_MACHO,
    FORMAT_MACHO_FAT,
    FORMAT_MZ,
    FORMAT_PE,
    FORMAT_RAW,
    LoadedBinary,
    LoadPolicy,
    is_within,
    load_binary,
    normalize_root,
    sniff_format,
    validate_path_syntax,
)
from fixtures.builders import (
    TINY_PE_SHA256,
    build_elf_header,
    build_fat_header,
    build_java_class,
    build_macho_header,
    build_tiny_pe,
)
from realbin import NATIVE_FORMATS, requires_real_binaries, system_binaries

IS_WINDOWS = os.name == "nt"


def policy_for(*roots: str, max_bytes: int = loader.DEFAULT_MAX_FILE_BYTES) -> LoadPolicy:
    return LoadPolicy(max_bytes=max_bytes, allowed_roots=tuple(normalize_root(root) for root in roots))


def write(path, data: bytes) -> str:
    with open(path, "wb") as handle:
        handle.write(data)
    return str(path)


# ---------------------------------------------------------------------------
# syntax
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("path", ["/a/b", "/", "/a//b", "/tmp/x.exe", "/a/b c/d", "/a/..b/c", "/a/b../c"])
def test_posix_syntax_accepts(path):
    assert validate_path_syntax(path, windows=False) == path


@pytest.mark.parametrize(
    "path, fragment",
    [
        (None, "must be a string"),
        (b"/a", "must be a string"),
        ("", "is empty"),
        ("/" + "a" * loader.MAX_PATH_CHARS, "longer than"),
        ("/a\x00b", "NUL"),
        ("a/b", "absolute"),
        ("./a", "absolute"),
        ("/a/../b", "'..'"),
        ("/a/./b", "'..'"),
        ("/a/..", "'..'"),
    ],
)
def test_posix_syntax_rejects(path, fragment):
    with pytest.raises(InvalidPathError, match=fragment.replace("(", r"\(")):
        validate_path_syntax(path, windows=False)


@pytest.mark.parametrize(
    "path",
    ["C:\\a\\b.exe", "c:/a/b", "D:\\", "C:\\a b\\c.d.e", "Z:\\samples\\.hidden", "C:\\x\\..a\\b", "C:\\com10\\nul1"],
)
def test_windows_syntax_accepts(path):
    assert validate_path_syntax(path, windows=True) == path


@pytest.mark.parametrize(
    "path, fragment",
    [
        ("\\\\server\\share\\x.exe", "UNC"),
        ("//server/share/x.exe", "UNC"),
        ("\\\\?\\C:\\x.exe", "UNC"),
        ("\\\\.\\PhysicalDrive0", "UNC"),
        ("\\/server/x", "UNC"),
        ("C:foo.exe", "drive letter"),
        ("\\foo\\bar.exe", "drive letter"),
        ("foo\\bar.exe", "drive letter"),
        ("C:\\a\\..\\b", "'..'"),
        ("C:\\a\\.\\b", "'..'"),
        ("C:/a/../b", "'..'"),
        ("C:\\a\\...\\b", "'..'"),
        ("C:\\a\\. .\\b", "'..'"),
        ("C:\\a\\b.exe.", "dot or space"),
        ("C:\\a\\b.exe ", "dot or space"),
        ("C:\\a\\file.exe:stream", "alternate data streams"),
        ("C:\\a\\file.exe::$DATA", "alternate data streams"),
        ("C:\\a\\b?c", "not allowed"),
        ("C:\\a\\b*c", "not allowed"),
        ("C:\\a\\b<c", "not allowed"),
        ("C:\\a\\b\x01c", "not allowed"),
        ("C:\\a\\NUL", "reserved Windows device"),
        ("C:\\a\\nul.txt", "reserved Windows device"),
        ("C:\\a\\con", "reserved Windows device"),
        ("C:\\a\\COM1", "reserved Windows device"),
        ("C:\\a\\lpt9.log", "reserved Windows device"),
        ("C:\\a\\CONIN$", "reserved Windows device"),
        ("C:\\a\\com\u00b9", "reserved Windows device"),
    ],
)
def test_windows_syntax_rejects(path, fragment):
    with pytest.raises(InvalidPathError, match=fragment.replace("$", r"\$").replace("(", r"\(")):
        validate_path_syntax(path, windows=True)


@pytest.mark.parametrize(
    "name",
    ["nul .txt", "con .txt", "com1 .log", "lpt1 .x", "aux .x", "conin$ .x", "PRN  .a.b", "nul .", "con ", "com1.."],
)
def test_windows_device_names_with_spaces_before_the_extension_are_rejected(name):
    """Win32 name parsing strips trailing spaces from the base name, so "nul .txt" is the NUL device."""
    with pytest.raises(InvalidPathError):
        validate_path_syntax("C:\\a\\" + name, windows=True)
    if name[-1] not in ". ":
        with pytest.raises(InvalidPathError, match="reserved Windows device"):
            validate_path_syntax("C:\\a\\" + name + "\\b", windows=True)


@pytest.mark.parametrize("name", ["nul1 .txt", "a con .txt", "com10 .log", "conx .y"])
def test_windows_names_that_only_resemble_devices_are_accepted(name):
    path = "C:\\a\\" + name
    assert validate_path_syntax(path, windows=True) == path


def test_default_rules_follow_the_running_os():
    if IS_WINDOWS:
        with pytest.raises(InvalidPathError):
            validate_path_syntax("/etc/passwd")
    else:
        with pytest.raises(InvalidPathError):
            validate_path_syntax("C:\\x.exe")


# ---------------------------------------------------------------------------
# roots and policy
# ---------------------------------------------------------------------------

def test_normalize_root(tmp_path):
    assert normalize_root(str(tmp_path)) == os.path.realpath(str(tmp_path))
    with pytest.raises(ValueError, match="non-empty"):
        normalize_root("  ")
    with pytest.raises(ValueError, match="non-empty"):
        normalize_root(None)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="not an absolute path"):
        normalize_root("relative/dir")
    with pytest.raises(ValueError, match="not an existing directory"):
        normalize_root(str(tmp_path / "missing"))
    file_path = write(tmp_path / "f.bin", b"x")
    with pytest.raises(ValueError, match="not an existing directory"):
        normalize_root(file_path)


def test_is_within(tmp_path):
    root = os.path.realpath(str(tmp_path))
    assert is_within(root, root)
    assert is_within(os.path.join(root, "a", "b"), root)
    assert not is_within(root + "x", root)
    assert not is_within(os.path.dirname(root), root)


def test_is_within_handles_incomparable_paths(monkeypatch):
    def boom(paths):
        raise ValueError("Paths don't have the same drive")

    monkeypatch.setattr(loader.os.path, "commonpath", boom)
    assert not is_within("C:\\a", "D:\\")


def test_policy_modes_and_validation(tmp_path):
    assert LoadPolicy().mode == loader.FILE_ACCESS_DISABLED
    assert LoadPolicy(allow_any_path=True).mode == loader.FILE_ACCESS_UNRESTRICTED
    assert policy_for(str(tmp_path)).mode == loader.FILE_ACCESS_RESTRICTED
    for bad in (-1, True, 1.5, "10"):
        with pytest.raises(ValueError, match="max_bytes"):
            LoadPolicy(max_bytes=bad)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="mutually exclusive"):
        LoadPolicy(allowed_roots=(str(tmp_path),), allow_any_path=True)


def test_disabled_policy_denies_before_touching_the_file_system(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("the file system must not be consulted")

    monkeypatch.setattr(loader.os, "lstat", forbidden)
    monkeypatch.setattr(loader.os.path, "realpath", forbidden)
    with pytest.raises(AccessDeniedError, match="file access is disabled"):
        load_binary(str(tmp_path / "anything.bin"), LoadPolicy())


def test_restricted_policy(tmp_path):
    inside = tmp_path / "inside"
    outside = tmp_path / "outside"
    inside.mkdir()
    outside.mkdir()
    good = write(inside / "a.bin", b"\x00\x01")
    bad = write(outside / "b.bin", b"\x00\x01")
    policy = policy_for(str(inside))
    assert load_binary(good, policy).data == b"\x00\x01"
    with pytest.raises(AccessDeniedError, match="outside"):
        load_binary(bad, policy)
    # a missing file outside the roots is reported as denied, revealing nothing about it
    with pytest.raises(AccessDeniedError):
        load_binary(str(outside / "missing.bin"), policy)
    # a missing file inside is "not found"
    with pytest.raises(MissingFileError):
        load_binary(str(inside / "missing.bin"), policy)


def test_unresolvable_path(tmp_path, monkeypatch):
    def broken(path):
        raise OSError("loop")

    monkeypatch.setattr(loader.os.path, "realpath", broken)
    with pytest.raises(InvalidPathError, match="cannot be resolved"):
        load_binary(str(tmp_path / "x.bin"), LoadPolicy(allow_any_path=True))


def test_unrestricted_policy_reads_anywhere(tmp_path):
    path = write(tmp_path / "a.bin", b"abc")
    binary = load_binary(path, LoadPolicy(allow_any_path=True))
    assert binary.data == b"abc"
    assert binary.real_path == os.path.realpath(path)


def test_hard_links_are_refused_on_request(tmp_path):
    inside = tmp_path / "inside"
    outside = tmp_path / "outside"
    inside.mkdir()
    outside.mkdir()
    secret = write(outside / "secret.bin", b"secret")
    alias = str(inside / "alias.bin")
    try:
        os.link(secret, alias)
    except (OSError, NotImplementedError) as exc:  # pragma: no cover - a file system without hard links
        pytest.skip(f"cannot create hard links here: {exc}")
    single = write(inside / "single.bin", b"one")
    roots = (normalize_root(str(inside)),)
    # a hard link is the file itself under another name: by default it is read like any other file
    assert load_binary(alias, LoadPolicy(allowed_roots=roots)).data == b"secret"
    strict = LoadPolicy(allowed_roots=roots, refuse_hard_links=True)
    with pytest.raises(AccessDeniedError, match="has 2 hard links") as caught:
        load_binary(alias, strict)
    assert caught.value.details == {"links": 2}
    assert load_binary(single, strict).data == b"one"  # a file with one name is fine
    with pytest.raises(ValueError, match="refuse_hard_links"):
        LoadPolicy(refuse_hard_links=1)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# file types
# ---------------------------------------------------------------------------

def test_directory_is_rejected(tmp_path):
    (tmp_path / "d").mkdir()
    with pytest.raises(InvalidPathError, match="is a directory"):
        load_binary(str(tmp_path / "d"), policy_for(str(tmp_path)))


def test_missing_parent_is_not_found(tmp_path):
    with pytest.raises(MissingFileError):
        load_binary(str(tmp_path / "no" / "such" / "file"), policy_for(str(tmp_path)))


def _symlink_or_skip(target: str, link: str, directory: bool = False) -> None:
    try:
        os.symlink(target, link, target_is_directory=directory)
    except (OSError, NotImplementedError) as exc:  # Windows without the symlink privilege
        pytest.skip(f"cannot create symbolic links here: {exc}")


def _directory_link_or_skip(target: str, link: str) -> None:
    """A symbolic link to a directory, or on Windows without the symlink privilege a junction (no privilege)."""
    try:
        os.symlink(target, link, target_is_directory=True)
        return
    except (OSError, NotImplementedError) as exc:
        reason = exc
    try:
        import _winapi  # CPython's own tests create junctions this way

        _winapi.CreateJunction(target, link)
    except (ImportError, AttributeError, OSError) as exc:
        pytest.skip(f"cannot create directory links here: {reason}; {exc}")


def test_symlink_is_rejected(tmp_path):
    target = write(tmp_path / "real.bin", b"x")
    link = str(tmp_path / "link.bin")
    _symlink_or_skip(target, link)
    with pytest.raises(InvalidPathError, match="symbolic link"):
        load_binary(link, policy_for(str(tmp_path)))


def test_symlinked_directory_escaping_the_root_is_denied(tmp_path):
    root = tmp_path / "root"
    secret = tmp_path / "secret"
    root.mkdir()
    secret.mkdir()
    write(secret / "key.bin", b"secret")
    _directory_link_or_skip(str(secret), str(root / "escape"))
    with pytest.raises(AccessDeniedError):
        load_binary(str(root / "escape" / "key.bin"), policy_for(str(root)))


@pytest.mark.parametrize(
    "step, expected, fragment",
    [
        # after the containment check, before lstat: lstat and open both reach the outside file
        ("_lstat", AccessDeniedError, "changed while it was being opened and now leads outside"),
        # after lstat, before the open: the opened file is not the inspected one
        ("_open", InvalidPathError, "replaced while it was being opened"),
    ],
)
def test_a_directory_swapped_for_a_link_while_opening_is_caught(tmp_path, monkeypatch, step, expected, fragment):
    """The race between the containment check and the open (a symlink, or a junction on Windows)."""
    root = tmp_path / "root"
    secret = tmp_path / "secret"
    (root / "dir").mkdir(parents=True)
    secret.mkdir()
    path = write(root / "dir" / "a.bin", b"inside")
    write(secret / "a.bin", b"secret")
    policy = policy_for(str(root))
    real_step = getattr(loader, step)

    def swap_then_continue(target):
        os.rename(root / "dir", root / "old")
        _directory_link_or_skip(str(secret), str(root / "dir"))
        return real_step(target)

    monkeypatch.setattr(loader, step, swap_then_continue)
    with pytest.raises(expected, match=fragment):
        load_binary(path, policy)


def test_the_opened_file_must_be_the_one_the_path_leads_to(tmp_path, monkeypatch):
    """Platform-independent: the path resolves inside the roots after the open, but to another file."""
    path = write(tmp_path / "a.bin", b"opened")
    other = write(tmp_path / "b.bin", b"switched back")
    policy = policy_for(str(tmp_path))
    real_stat = os.stat
    monkeypatch.setattr(loader.os, "stat", lambda value, *args, **kwargs: real_stat(other))
    with pytest.raises(InvalidPathError, match="changed while it was being opened"):
        load_binary(path, policy)
    monkeypatch.setattr(loader.os, "stat", lambda value, *args, **kwargs: (_ for _ in ()).throw(OSError("gone")))
    with pytest.raises(InvalidPathError, match="changed while it was being opened"):
        load_binary(path, policy)


def test_a_path_leading_outside_after_the_open_is_denied(tmp_path, monkeypatch):
    """Platform-independent twin of the symlink race: the second resolution leads outside the roots."""
    inside = tmp_path / "inside"
    inside.mkdir()
    path = write(inside / "a.bin", b"x")
    policy = policy_for(str(inside))
    real_realpath = os.path.realpath
    calls = []

    def resolve(value, *args, **kwargs):
        calls.append(value)
        return real_realpath(value) if len(calls) == 1 else str(tmp_path / "elsewhere.bin")

    monkeypatch.setattr(loader.os.path, "realpath", resolve)
    monkeypatch.setattr(loader.os, "stat", lambda value, *args, **kwargs: os.lstat(path))
    with pytest.raises(AccessDeniedError, match="now leads outside"):
        load_binary(path, policy)
    calls.clear()
    assert load_binary(path, LoadPolicy(allow_any_path=True)).data == b"x"  # no roots: nothing to confirm
    assert len(calls) == 1


@pytest.mark.parametrize(
    "outside_name, outside_data",
    [
        # lstat and open reach an outside file above the size limit: its size must not be reported
        ("a.bin", b"s" * 5000),
        # the outside directory has no such file: its absence must not be reported
        ("other.bin", b"s"),
    ],
)
def test_a_swapped_directory_reveals_nothing_about_the_outside_file(tmp_path, monkeypatch, outside_name, outside_data):
    """A directory swapped for a link after the containment check, before lstat (a symlink, or a junction)."""
    root = tmp_path / "root"
    secret = tmp_path / "secret"
    (root / "dir").mkdir(parents=True)
    secret.mkdir()
    path = write(root / "dir" / "a.bin", b"inside")
    write(secret / outside_name, outside_data)
    policy = policy_for(str(root), max_bytes=1000)
    real_lstat = loader._lstat

    def swap_then_continue(target):
        os.rename(root / "dir", root / "old")
        _directory_link_or_skip(str(secret), str(root / "dir"))
        return real_lstat(target)

    monkeypatch.setattr(loader, "_lstat", swap_then_continue)
    with pytest.raises(AccessDeniedError, match="now leads outside") as caught:
        load_binary(path, policy)
    assert caught.value.details == {}


def _leads_outside_after_the_check(monkeypatch, tmp_path, opened_like=None):
    """The first resolution (the containment check) is real; every later one leads outside the roots."""
    real_realpath = os.path.realpath
    calls = []

    def resolve(value, *args, **kwargs):
        calls.append(value)
        return real_realpath(value) if len(calls) == 1 else str(tmp_path / "elsewhere" / "x.bin")

    monkeypatch.setattr(loader.os.path, "realpath", resolve)
    if opened_like is not None:
        monkeypatch.setattr(loader.os, "stat", lambda value, *args, **kwargs: os.lstat(opened_like))
    return calls


def test_a_file_above_the_limit_reached_outside_the_roots_is_denied_not_measured(tmp_path, monkeypatch):
    """Platform-independent twin: the containment re-check runs before the size check."""
    inside = tmp_path / "inside"
    inside.mkdir()
    path = write(inside / "big.bin", b"b" * 5000)
    policy = policy_for(str(inside), max_bytes=1000)
    _leads_outside_after_the_check(monkeypatch, tmp_path, opened_like=path)
    with pytest.raises(AccessDeniedError, match="now leads outside"):
        load_binary(path, policy)


def test_a_file_with_hard_links_reached_outside_the_roots_is_denied_not_counted(tmp_path, monkeypatch):
    inside = tmp_path / "inside"
    inside.mkdir()
    path = write(inside / "a.bin", b"a")
    try:
        os.link(path, str(inside / "alias.bin"))
    except (OSError, NotImplementedError) as exc:  # pragma: no cover - a file system without hard links
        pytest.skip(f"cannot create hard links here: {exc}")
    roots = (normalize_root(str(inside)),)
    _leads_outside_after_the_check(monkeypatch, tmp_path, opened_like=path)
    with pytest.raises(AccessDeniedError, match="now leads outside"):
        load_binary(path, LoadPolicy(allowed_roots=roots, refuse_hard_links=True))


@pytest.mark.parametrize("kind", ["missing", "directory", "lstat-denied", "open-failed"])
def test_errors_describing_a_file_outside_the_roots_become_denials(tmp_path, monkeypatch, kind):
    """lstat/open errors and file-type errors are reported only while the path still leads inside the roots."""
    inside = tmp_path / "inside"
    inside.mkdir()
    policy = policy_for(str(inside))
    real_realpath = os.path.realpath
    if kind == "missing":
        path = str(inside / "missing.bin")
    elif kind == "directory":
        (inside / "d").mkdir()
        path = str(inside / "d")
    elif kind == "lstat-denied":
        path = write(inside / "a.bin", b"a")
        denied = PermissionError(errno.EACCES, "no")
        monkeypatch.setattr(loader.os, "lstat", lambda value: (_ for _ in ()).throw(denied))
    else:
        path = write(inside / "a.bin", b"a")
        monkeypatch.setattr(loader.os, "open", lambda *a, **k: (_ for _ in ()).throw(OSError(errno.EIO, "I/O")))
    calls = _leads_outside_after_the_check(monkeypatch, tmp_path)
    with pytest.raises(AccessDeniedError, match="now leads outside"):
        load_binary(path, policy)
    assert len(calls) == 2
    # without a change of the path the specific error is reported as before
    monkeypatch.setattr(loader.os.path, "realpath", real_realpath)
    with pytest.raises((MissingFileError, InvalidPathError, AccessDeniedError)) as caught:
        load_binary(path, policy)
    assert "now leads outside" not in str(caught.value)


def test_unrestricted_errors_are_reported_without_a_second_resolution(tmp_path, monkeypatch):
    calls = []
    real_realpath = os.path.realpath
    monkeypatch.setattr(loader.os.path, "realpath", lambda value, *a, **k: calls.append(value) or real_realpath(value))
    with pytest.raises(MissingFileError):
        load_binary(str(tmp_path / "missing.bin"), LoadPolicy(allow_any_path=True))
    assert len(calls) == 1


def test_an_unresolvable_path_after_an_error_keeps_the_specific_error(tmp_path, monkeypatch):
    inside = tmp_path / "inside"
    inside.mkdir()
    policy = policy_for(str(inside))
    real_realpath = os.path.realpath
    calls = []

    def resolve(value, *args, **kwargs):
        calls.append(value)
        if len(calls) == 1:
            return real_realpath(value)
        raise OSError(errno.ELOOP, "loop")

    monkeypatch.setattr(loader.os.path, "realpath", resolve)
    with pytest.raises(MissingFileError):
        load_binary(str(inside / "missing.bin"), policy)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFOs are POSIX-only")
def test_fifo_is_rejected_without_blocking(tmp_path):
    fifo = str(tmp_path / "pipe")
    os.mkfifo(fifo)
    with pytest.raises(InvalidPathError, match="not a regular file"):
        load_binary(fifo, policy_for(str(tmp_path)))


def test_reparse_point_links_are_recognised():
    class Info:
        st_mode = stat.S_IFREG | 0o644
        st_reparse_tag = 0xA0000003  # IO_REPARSE_TAG_MOUNT_POINT (a junction)

    assert loader._is_link(Info())  # type: ignore[arg-type]
    Info.st_reparse_tag = 0x9000001A  # a cloud-file placeholder is not a link
    assert not loader._is_link(Info())  # type: ignore[arg-type]

    class Symlink:
        st_mode = stat.S_IFLNK | 0o777

    assert loader._is_link(Symlink())  # type: ignore[arg-type]


def test_link_reported_by_lstat_is_rejected(tmp_path, monkeypatch):
    """Platform-independent twin of test_symlink_is_rejected (which needs the symlink privilege on Windows)."""
    path = write(tmp_path / "x.bin", b"data")
    policy = policy_for(str(tmp_path))
    real_lstat = os.lstat

    class Link:
        st_mode = stat.S_IFLNK | 0o777
        st_ino = 1
        st_dev = 1

    # Only the target reports a link, and resolution is the identity, so realpath() never tries readlink().
    monkeypatch.setattr(loader.os.path, "realpath", lambda value, *args, **kwargs: value)
    monkeypatch.setattr(loader.os, "lstat", lambda value: Link() if os.fspath(value) == path else real_lstat(value))
    with pytest.raises(InvalidPathError, match="symbolic link or junction"):
        load_binary(path, policy)


def test_unresolvable_root(tmp_path, monkeypatch):
    def broken(path, *args, **kwargs):
        raise OSError(22, "Invalid argument")

    monkeypatch.setattr(loader.os.path, "realpath", broken)
    with pytest.raises(ValueError, match="cannot be resolved"):
        normalize_root(str(tmp_path))


def test_special_file_is_rejected(tmp_path, monkeypatch):
    path = write(tmp_path / "dev", b"")
    real = os.lstat(path)

    class Fake:
        st_mode = stat.S_IFCHR | 0o666
        st_ino = real.st_ino
        st_dev = real.st_dev

    monkeypatch.setattr(loader.os, "lstat", lambda p: Fake())
    with pytest.raises(InvalidPathError, match="not a regular file"):
        load_binary(path, policy_for(str(tmp_path)))


# ---------------------------------------------------------------------------
# OS error mapping
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "exc, expected, fragment",
    [
        (PermissionError(errno.EACCES, "denied"), AccessDeniedError, "denied access"),
        (OSError(errno.EIO, "I/O error"), InvalidPathError, "cannot be inspected"),
        (NotADirectoryError(errno.ENOTDIR, "not a dir"), MissingFileError, "no file"),
    ],
)
def test_lstat_errors(tmp_path, monkeypatch, exc, expected, fragment):
    def fail(path):
        raise exc

    monkeypatch.setattr(loader.os, "lstat", fail)
    with pytest.raises(expected, match=fragment):
        load_binary(str(tmp_path / "x.bin"), policy_for(str(tmp_path)))


@pytest.mark.parametrize(
    "exc, expected, fragment",
    [
        (PermissionError(errno.EACCES, "denied"), AccessDeniedError, "denied access"),
        (FileNotFoundError(errno.ENOENT, "gone"), MissingFileError, "no file"),
        (OSError(errno.ELOOP, "too many links"), InvalidPathError, "symbolic link"),
        (OSError(errno.EIO, "I/O error"), InvalidPathError, "cannot be opened"),
    ],
)
def test_open_errors(tmp_path, monkeypatch, exc, expected, fragment):
    path = write(tmp_path / "x.bin", b"data")

    def fail(*args, **kwargs):
        raise exc

    monkeypatch.setattr(loader.os, "open", fail)
    with pytest.raises(expected, match=fragment):
        load_binary(path, policy_for(str(tmp_path)))


def test_replaced_file_is_rejected(tmp_path, monkeypatch):
    path = write(tmp_path / "x.bin", b"data")
    real_fstat = os.fstat

    class Swapped:
        def __init__(self, info):
            self.st_mode = info.st_mode
            self.st_size = info.st_size
            self.st_ino = info.st_ino + 1
            self.st_dev = info.st_dev

    monkeypatch.setattr(loader.os, "fstat", lambda fd: Swapped(real_fstat(fd)))
    with pytest.raises(InvalidPathError, match="replaced"):
        load_binary(path, policy_for(str(tmp_path)))


def test_opened_handle_must_be_a_regular_file(tmp_path, monkeypatch):
    path = write(tmp_path / "x.bin", b"data")
    real_fstat = os.fstat
    closed = []
    real_close = os.close

    class NotRegular:
        def __init__(self, info):
            self.st_mode = stat.S_IFIFO | 0o600
            self.st_size = info.st_size
            self.st_ino = info.st_ino
            self.st_dev = info.st_dev

    def close(fd):
        closed.append(fd)
        real_close(fd)

    monkeypatch.setattr(loader.os, "fstat", lambda fd: NotRegular(real_fstat(fd)))
    monkeypatch.setattr(loader.os, "close", close)
    with pytest.raises(InvalidPathError, match="not a regular file"):
        load_binary(path, policy_for(str(tmp_path)))
    assert closed, "the descriptor must be closed on failure"


# ---------------------------------------------------------------------------
# size and reading
# ---------------------------------------------------------------------------

def test_size_limit(tmp_path):
    path = write(tmp_path / "x.bin", b"a" * 101)
    with pytest.raises(LimitExceededError) as info:
        load_binary(path, policy_for(str(tmp_path), max_bytes=100))
    assert info.value.details == {"size": 101, "max_bytes": 100}
    exact = write(tmp_path / "y.bin", b"a" * 100)
    assert load_binary(exact, policy_for(str(tmp_path), max_bytes=100)).size == 100


def test_empty_file(tmp_path):
    binary = load_binary(write(tmp_path / "empty.bin", b""), policy_for(str(tmp_path)))
    assert binary.data == b"" and binary.size == 0 and binary.format == FORMAT_EMPTY


class _Reads(io.RawIOBase):
    """A handle returning the given chunks, then b''."""

    def __init__(self, chunks):
        self._chunks = list(chunks)

    def read(self, size=-1):
        return self._chunks.pop(0) if self._chunks else b""


def test_read_exact_joins_short_reads():
    assert loader._read_exact(_Reads([b"ab", b"cd"]), 4) == b"abcd"  # type: ignore[arg-type]
    assert loader._read_exact(_Reads([]), 0) == b""  # type: ignore[arg-type]


def test_read_exact_detects_a_shrinking_file():
    with pytest.raises(InputError, match="shorter"):
        loader._read_exact(_Reads([b"ab"]), 4)  # type: ignore[arg-type]


def test_read_exact_detects_a_growing_file():
    with pytest.raises(InputError, match="grew"):
        loader._read_exact(_Reads([b"abcd", b"e"]), 4)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "exc, expected, fragment",
    [
        # a byte-range lock held by another process fails the read with ERROR_LOCK_VIOLATION on Windows
        (PermissionError(errno.EACCES, "Permission denied"), AccessDeniedError, "denied reading"),
        (OSError(errno.EIO, "Input/output error"), InputError, "could not be read: Input/output error"),
    ],
)
def test_os_errors_while_reading_are_mapped(tmp_path, monkeypatch, exc, expected, fragment):
    path = write(tmp_path / "x.bin", b"data")
    handles = []

    def fail(handle, size):
        handles.append(handle)
        raise exc

    monkeypatch.setattr(loader, "_read_exact", fail)
    with pytest.raises(expected, match=fragment) as caught:
        load_binary(path, policy_for(str(tmp_path)))
    assert type(caught.value) is expected
    assert handles and handles[0].closed, "the handle must be closed on failure"


def test_tiny_pe_round_trip(tiny_pe):
    binary = load_binary(tiny_pe, policy_for(os.path.dirname(tiny_pe)))
    data = build_tiny_pe()
    assert binary.data == data
    assert isinstance(binary.data, bytes)
    assert binary.name == "tiny_pe.bin"
    assert binary.path == tiny_pe
    assert binary.size == 1024
    assert binary.format == FORMAT_PE
    assert binary.format_details == {"machine": "x86_64", "sections": 1, "dll": False, "bits": 64}
    assert binary.sha256 == TINY_PE_SHA256 == hashlib.sha256(data).hexdigest()
    assert binary.digest("md5") == hashlib.md5(data).hexdigest()
    assert binary.digest("sha1") == hashlib.sha1(data).hexdigest()
    assert binary.digest("sha1") is binary.digest("sha1")  # cached
    assert binary.describe() == {
        "path": tiny_pe,
        "name": "tiny_pe.bin",
        "size": 1024,
        "format": "pe",
        "sha256": TINY_PE_SHA256,
    }
    assert "tiny_pe.bin" in repr(binary)
    binary.require_format(FORMAT_PE, FORMAT_ELF)
    with pytest.raises(UnsupportedBinaryError) as info:
        binary.require_format(FORMAT_ELF)
    assert info.value.details == {"format": "pe", "supported": ["elf"]}
    with pytest.raises(InternalError):
        binary.require_format()
    with pytest.raises(InternalError):
        binary.require_format("exe")
    with pytest.raises(InternalError):
        binary.digest("crc32")


def test_bundled_fixture_is_pinned(tiny_pe):
    with open(tiny_pe, "rb") as handle:
        assert hashlib.sha256(handle.read()).hexdigest() == TINY_PE_SHA256


# ---------------------------------------------------------------------------
# format sniffing
# ---------------------------------------------------------------------------

def _pe32() -> bytes:
    data = bytearray(build_tiny_pe())
    struct.pack_into("<H", data, 0x58, 0x10B)  # optional header magic: PE32
    struct.pack_into("<H", data, 0x44, 0x14C)  # machine: i386
    struct.pack_into("<H", data, 0x56, 0x2102)  # characteristics: DLL
    return bytes(data)


@pytest.mark.parametrize(
    "data, expected",
    [
        (b"", (FORMAT_EMPTY, {})),
        (b"M", (FORMAT_RAW, {})),
        (b"MZ", (FORMAT_MZ, {})),
        (b"MZ" + bytes(0x3E), (FORMAT_MZ, {})),
        (b"MZ" + bytes(0x3A) + struct.pack("<I", 0xFFFFFFF0), (FORMAT_MZ, {})),
        (build_tiny_pe()[:0x58], (FORMAT_PE, {"machine": "x86_64", "sections": 1, "dll": False})),
        (_pe32(), (FORMAT_PE, {"machine": "x86", "sections": 1, "dll": True, "bits": 32})),
        (build_elf_header(64, True, 62, 2), (FORMAT_ELF, {"bits": 64, "endian": "little", "type": "executable", "machine": "x86_64"})),
        (build_elf_header(32, False, 8, 3), (FORMAT_ELF, {"bits": 32, "endian": "big", "type": "shared", "machine": "mips"})),
        (build_elf_header(64, True, 0x9999, 9), (FORMAT_ELF, {"bits": 64, "endian": "little", "type": "0x9", "machine": "0x9999"})),
        (b"\x7fELF", (FORMAT_ELF, {})),
        (b"\x7fELF\x07\x07", (FORMAT_ELF, {})),
        (b"\x7fELF\x02\x01" + bytes(10), (FORMAT_ELF, {"bits": 64, "endian": "little"})),
        (build_macho_header(64, True, 0x0100000C), (FORMAT_MACHO, {"bits": 64, "endian": "little", "machine": "arm64"})),
        (build_macho_header(32, False, 18), (FORMAT_MACHO, {"bits": 32, "endian": "big", "machine": "ppc"})),
        (b"\xcf\xfa\xed\xfe", (FORMAT_MACHO, {"bits": 64, "endian": "little"})),
        (build_fat_header([0x01000007, 0x0100000C]), (FORMAT_MACHO_FAT, {"architectures": ["x86_64", "arm64"]})),
        (build_fat_header([7], wide=True), (FORMAT_MACHO_FAT, {"architectures": ["x86"]})),
        (build_java_class(), (FORMAT_RAW, {})),
        (build_fat_header([7, 7, 7])[:20], (FORMAT_RAW, {})),
        (b"\xca\xfe\xba\xbe", (FORMAT_RAW, {})),
        (b"\x00\x00\x00\x00garbage", (FORMAT_RAW, {})),
    ],
)
def test_sniff_format(data, expected):
    info = sniff_format(data)
    assert (info.format, info.details) == expected


def test_sniff_format_never_raises_on_mutations():
    seeds = [build_tiny_pe(), build_elf_header(), build_elf_header(32, False), build_macho_header(), build_fat_header([7, 12])]
    rng = random.Random(0x5EED)
    for _ in range(3000):
        data = bytearray(rng.choice(seeds))
        for _ in range(rng.randint(1, 8)):
            choice = rng.random()
            if choice < 0.5 and data:
                data[rng.randrange(len(data))] ^= 1 << rng.randrange(8)
            elif choice < 0.75:
                del data[rng.randrange(len(data) + 1) :]
            else:
                position = rng.randrange(max(1, len(data) - 3))
                data[position : position + 4] = struct.pack("<I", rng.choice([0, 0xFFFFFFFF, 0x3C, 0x7FFFFFFF]))
        info = sniff_format(bytes(data))
        assert info.format in loader.FORMATS


# ---------------------------------------------------------------------------
# real binaries (opt-in)
# ---------------------------------------------------------------------------

@requires_real_binaries
def test_real_system_binaries():
    paths = system_binaries()
    if not paths:
        pytest.skip("no known system binary on this platform")
    platform = "linux" if sys.platform.startswith("linux") else sys.platform
    for path in paths:
        binary = load_binary(path, LoadPolicy(allow_any_path=True))
        assert binary.size > 0
        assert binary.format in NATIVE_FORMATS[platform], (path, binary.format)
        assert len(binary.sha256) == 64


def test_loaded_binary_direct_construction():
    binary = LoadedBinary("/x/y.bin", "/x/y.bin", build_elf_header())
    assert binary.format == FORMAT_ELF and binary.name == "y.bin"
