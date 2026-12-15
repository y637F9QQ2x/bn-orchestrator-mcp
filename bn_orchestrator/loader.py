"""Secure, read-only loading of the files that ``raw_bytes`` tools analyse.

The target is untrusted data.  It is opened with ``os.open`` and read; it is
never executed, imported, memory-mapped or handed to anything that could
interpret it as code.  :func:`load_binary` applies these checks, in order:

1. **Syntax** (pure, :func:`validate_path_syntax`): a string of at most
   4096 characters without NUL; absolute (drive-qualified on Windows); no
   ``.`` or ``..`` components; on Windows additionally no UNC, network or
   device-namespace paths (``\\\\server\\share``, ``\\\\?\\``, ``\\\\.\\``),
   no reserved device names (``CON``, ``NUL``, ``COM1``, ...), no alternate
   data streams, no characters Windows forbids and no components ending in a
   dot or space (which Windows silently strips).
2. **Policy** (:class:`LoadPolicy`): file access must be enabled; when
   allowed roots are configured the fully resolved path must lie inside one of
   them.  Containment is decided before the file is touched, so nothing about
   files outside the roots is revealed.
3. **Type**: the last component must be a regular file -- not a directory,
   device, FIFO, socket, symbolic link or junction (``lstat``).
4. **Open**: without following symbolic links where the OS supports it
   (``O_NOFOLLOW``), without blocking on FIFOs (``O_NONBLOCK``); the opened
   handle must be the same regular file that was inspected (``fstat``).  With
   allowed roots the path is then resolved once more: it must still lie
   inside them and lead to the opened file, so a directory swapped for a link
   between the check and the open is caught before any byte is read.  A hard
   link cannot be told apart from the file itself -- every name of a file is
   equally real -- so a hard link inside an allowed root to a file elsewhere
   (it takes write access to the root to create one) reads that file; with
   ``refuse_hard_links`` a file with more than one link is refused instead.
5. **Size**: a file above the policy maximum is refused before any byte is
   read; the read must return exactly the size ``fstat`` reported, so a file
   that changes while it is read is refused rather than half-analysed.

:func:`sniff_format` classifies the bytes (PE, MZ, ELF, Mach-O, fat Mach-O,
raw, empty) from bounds-checked header reads; it never raises.
"""

from __future__ import annotations

import errno
import hashlib
import io
import os
import re
import stat
import struct
from dataclasses import dataclass, field
from typing import Any, Dict, Optional, Tuple

from .errors import (
    AccessDeniedError,
    InputError,
    InternalError,
    InvalidPathError,
    LimitExceededError,
    MissingFileError,
    UnsupportedBinaryError,
)

__all__ = [
    "DEFAULT_MAX_FILE_BYTES",
    "FILE_ACCESS_DISABLED",
    "FILE_ACCESS_RESTRICTED",
    "FILE_ACCESS_UNRESTRICTED",
    "FORMATS",
    "FORMAT_ELF",
    "FORMAT_EMPTY",
    "FORMAT_MACHO",
    "FORMAT_MACHO_FAT",
    "FORMAT_MZ",
    "FORMAT_PE",
    "FORMAT_RAW",
    "MAX_PATH_CHARS",
    "FormatInfo",
    "LoadPolicy",
    "LoadedBinary",
    "is_within",
    "load_binary",
    "normalize_root",
    "sniff_format",
    "validate_path_syntax",
]

MIB = 1024 * 1024
DEFAULT_MAX_FILE_BYTES = 256 * MIB
MAX_PATH_CHARS = 4096

FILE_ACCESS_DISABLED = "disabled"
FILE_ACCESS_RESTRICTED = "restricted"
FILE_ACCESS_UNRESTRICTED = "unrestricted"

FORMAT_PE = "pe"
FORMAT_MZ = "mz"
FORMAT_ELF = "elf"
FORMAT_MACHO = "macho"
FORMAT_MACHO_FAT = "macho_fat"
FORMAT_RAW = "raw"
FORMAT_EMPTY = "empty"
FORMATS = (FORMAT_PE, FORMAT_MZ, FORMAT_ELF, FORMAT_MACHO, FORMAT_MACHO_FAT, FORMAT_RAW, FORMAT_EMPTY)

_IS_WINDOWS = os.name == "nt"
_DRIVE_ABSOLUTE = re.compile(r"^[A-Za-z]:[\\/]")
_WINDOWS_SEPARATORS = re.compile(r"[\\/]")
_WINDOWS_DEVICE = re.compile(
    r"^(con|prn|aux|nul|clock\$|conin\$|conout\$|com[0-9\u00b9\u00b2\u00b3]|lpt[0-9\u00b9\u00b2\u00b3])(\..*)?$",
    re.IGNORECASE,
)
_WINDOWS_FORBIDDEN = re.compile(r'[<>"|?*\x00-\x1f]')
_LINK_REPARSE_TAGS = frozenset(
    {getattr(stat, "IO_REPARSE_TAG_SYMLINK", 0xA000000C), getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003)}
)


# ---------------------------------------------------------------------------
# path syntax and policy
# ---------------------------------------------------------------------------

def validate_path_syntax(path: object, *, windows: bool = _IS_WINDOWS) -> str:
    """Return ``path`` when its syntax is acceptable, else raise :class:`InvalidPathError`.

    Pure: the file system is not consulted.  ``windows`` selects the rules
    (default: those of the running OS), so both rule sets can be tested
    anywhere.
    """
    if not isinstance(path, str):
        raise InvalidPathError("the path must be a string")
    if not path:
        raise InvalidPathError("the path is empty")
    if len(path) > MAX_PATH_CHARS:
        raise InvalidPathError(f"the path is longer than {MAX_PATH_CHARS} characters")
    if "\x00" in path:
        raise InvalidPathError("the path contains a NUL character")
    if windows:
        if len(path) >= 2 and path[0] in "\\/" and path[1] in "\\/":
            raise InvalidPathError(
                "UNC, network and device-namespace paths (\\\\server\\share, \\\\?\\, \\\\.\\) are not accepted"
            )
        if not _DRIVE_ABSOLUTE.match(path):
            raise InvalidPathError("the path must be absolute and start with a drive letter, such as C:\\samples\\a.exe")
        for part in _WINDOWS_SEPARATORS.split(path[3:]):
            if not part:
                continue
            if not part.strip(". "):
                raise InvalidPathError("'.' and '..' path components are not accepted")
            if part[-1] in ". ":
                raise InvalidPathError(f"the path component {part!r} ends in a dot or space, which Windows strips")
            if ":" in part:
                raise InvalidPathError("alternate data streams (name:stream) are not accepted")
            if _WINDOWS_FORBIDDEN.search(part):
                raise InvalidPathError("the path contains characters that are not allowed in Windows file names")
            # Win32 name parsing ignores the extension and trailing spaces of the base name ("nul .txt" is NUL),
            # as ntpath.isreserved does, so the device check looks at that stem.
            if _WINDOWS_DEVICE.match(part.partition(".")[0].rstrip(" ")):
                raise InvalidPathError(f"{part!r} is a reserved Windows device name")
    else:
        if not path.startswith("/"):
            raise InvalidPathError("the path must be absolute (start with '/')")
        for part in path.split("/"):
            if part in (".", ".."):
                raise InvalidPathError("'.' and '..' path components are not accepted")
    return path


def normalize_root(root: str) -> str:
    """The canonical form of an allowed root: absolute, resolved, an existing directory.

    Raises :class:`ValueError` (with a reason) when ``root`` is unusable.
    """
    if not isinstance(root, str) or not root.strip():
        raise ValueError("a root must be a non-empty path")
    if not os.path.isabs(root):
        raise ValueError(f"{root!r} is not an absolute path")
    try:
        real = os.path.realpath(root)
    except (OSError, ValueError) as exc:  # e.g. a component that cannot be read or resolved
        raise ValueError(f"{root!r} cannot be resolved: {exc}") from None
    if not os.path.isdir(real):
        raise ValueError(f"{root!r} is not an existing directory")
    return real


def is_within(path: str, root: str) -> bool:
    """True when ``path`` equals ``root`` or lies below it (both already resolved)."""
    target = os.path.normcase(path)
    base = os.path.normcase(root)
    try:
        return os.path.commonpath([target, base]) == base
    except ValueError:  # different drives, or a mix of absolute and relative paths
        return False


@dataclass(frozen=True)
class LoadPolicy:
    """What the loader may read.

    ``allowed_roots`` (resolved directories, see :func:`normalize_root`)
    restrict reads to those trees; ``allow_any_path`` permits any path.
    With neither, file access is disabled -- the fail-closed default.
    ``refuse_hard_links`` refuses files that have more than one name (hard
    link), one of which could lie outside the allowed roots.
    """

    max_bytes: int = DEFAULT_MAX_FILE_BYTES
    allowed_roots: Tuple[str, ...] = ()
    allow_any_path: bool = False
    refuse_hard_links: bool = False

    def __post_init__(self) -> None:
        if isinstance(self.max_bytes, bool) or not isinstance(self.max_bytes, int) or self.max_bytes < 0:
            raise ValueError("max_bytes must be a non-negative integer")
        object.__setattr__(self, "allowed_roots", tuple(self.allowed_roots))
        if self.allowed_roots and self.allow_any_path:
            raise ValueError("allowed_roots and allow_any_path are mutually exclusive")
        if not isinstance(self.refuse_hard_links, bool):
            raise ValueError("refuse_hard_links must be a boolean")

    @property
    def mode(self) -> str:
        if self.allowed_roots:
            return FILE_ACCESS_RESTRICTED
        if self.allow_any_path:
            return FILE_ACCESS_UNRESTRICTED
        return FILE_ACCESS_DISABLED


# ---------------------------------------------------------------------------
# format sniffing
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class FormatInfo:
    """Container format of a file and a few header facts (JSON-compatible values)."""

    format: str
    details: Dict[str, Any] = field(default_factory=dict)


_PE_MACHINES = {
    0x014C: "x86",
    0x8664: "x86_64",
    0xAA64: "arm64",
    0xA641: "arm64ec",
    0x01C0: "arm",
    0x01C4: "armnt",
    0x0200: "ia64",
    0x5032: "riscv32",
    0x5064: "riscv64",
}
_ELF_MACHINES = {
    2: "sparc",
    3: "x86",
    8: "mips",
    20: "ppc",
    21: "ppc64",
    22: "s390",
    40: "arm",
    43: "sparcv9",
    50: "ia64",
    62: "x86_64",
    183: "arm64",
    243: "riscv",
    258: "loongarch",
}
_ELF_TYPES = {0: "none", 1: "relocatable", 2: "executable", 3: "shared", 4: "core"}
_MACHO_CPUS = {
    7: "x86",
    0x01000007: "x86_64",
    12: "arm",
    0x0100000C: "arm64",
    0x0200000C: "arm64_32",
    18: "ppc",
    0x01000012: "ppc64",
}
_MACHO_MAGICS = {
    b"\xfe\xed\xfa\xce": (32, ">"),
    b"\xce\xfa\xed\xfe": (32, "<"),
    b"\xfe\xed\xfa\xcf": (64, ">"),
    b"\xcf\xfa\xed\xfe": (64, "<"),
}
# Java class files share the fat magic; a fat header lists few architectures, a
# class file's version field reads as a number >= 45 (the heuristic file(1) uses).
_MAX_FAT_ARCHS = 20


def _u16(data: bytes, offset: int, order: str = "<") -> Optional[int]:
    if offset < 0 or offset + 2 > len(data):
        return None
    return struct.unpack_from(order + "H", data, offset)[0]


def _u32(data: bytes, offset: int, order: str = "<") -> Optional[int]:
    if offset < 0 or offset + 4 > len(data):
        return None
    return struct.unpack_from(order + "I", data, offset)[0]


def _name(table: Dict[int, str], value: int) -> str:
    return table.get(value, f"0x{value:x}")


def _sniff_pe(data: bytes) -> FormatInfo:
    e_lfanew = _u32(data, 0x3C)
    if e_lfanew is None or e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\0\0":
        return FormatInfo(FORMAT_MZ, {})
    machine = _u16(data, e_lfanew + 4) or 0
    sections = _u16(data, e_lfanew + 6) or 0
    characteristics = _u16(data, e_lfanew + 22) or 0
    details: Dict[str, Any] = {
        "machine": _name(_PE_MACHINES, machine),
        "sections": sections,
        "dll": bool(characteristics & 0x2000),
    }
    magic = _u16(data, e_lfanew + 24)
    if magic == 0x10B:
        details["bits"] = 32
    elif magic == 0x20B:
        details["bits"] = 64
    return FormatInfo(FORMAT_PE, details)


def _sniff_elf(data: bytes) -> FormatInfo:
    details: Dict[str, Any] = {}
    if len(data) > 5:
        bits = {1: 32, 2: 64}.get(data[4])
        order = {1: "<", 2: ">"}.get(data[5])
        if bits is not None:
            details["bits"] = bits
        if order is not None:
            details["endian"] = "little" if order == "<" else "big"
            elf_type = _u16(data, 16, order)
            machine = _u16(data, 18, order)
            if elf_type is not None:
                details["type"] = _name(_ELF_TYPES, elf_type)
            if machine is not None:
                details["machine"] = _name(_ELF_MACHINES, machine)
    return FormatInfo(FORMAT_ELF, details)


def _sniff_macho(data: bytes, bits: int, order: str) -> FormatInfo:
    details: Dict[str, Any] = {"bits": bits, "endian": "little" if order == "<" else "big"}
    cpu = _u32(data, 4, order)
    if cpu is not None:
        details["machine"] = _name(_MACHO_CPUS, cpu)
    return FormatInfo(FORMAT_MACHO, details)


def _sniff_fat(data: bytes, wide: bool) -> Optional[FormatInfo]:
    count = _u32(data, 4, ">")
    if count is None or not 1 <= count <= _MAX_FAT_ARCHS:
        return None
    entry = 32 if wide else 20
    if 8 + count * entry > len(data):
        return None
    machines = []
    for index in range(count):
        cpu = _u32(data, 8 + index * entry, ">") or 0
        machines.append(_name(_MACHO_CPUS, cpu))
    return FormatInfo(FORMAT_MACHO_FAT, {"architectures": machines})


def sniff_format(data: bytes) -> FormatInfo:
    """Classify ``data`` by its header; never raises."""
    if not data:
        return FormatInfo(FORMAT_EMPTY, {})
    head = bytes(data[:4])
    if head[:2] == b"MZ":
        return _sniff_pe(data)
    if head == b"\x7fELF":
        return _sniff_elf(data)
    if head in _MACHO_MAGICS:
        bits, order = _MACHO_MAGICS[head]
        return _sniff_macho(data, bits, order)
    if head in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
        fat = _sniff_fat(data, wide=head[3] == 0xBF)
        if fat is not None:
            return fat
    return FormatInfo(FORMAT_RAW, {})


# ---------------------------------------------------------------------------
# the loaded file
# ---------------------------------------------------------------------------

class LoadedBinary:
    """The bytes of one file with its provenance.  Treat ``data`` as untrusted."""

    __slots__ = ("path", "real_path", "name", "data", "format", "format_details", "_digests")

    def __init__(self, path: str, real_path: str, data: bytes) -> None:
        info = sniff_format(data)
        self.path = path
        self.real_path = real_path
        self.name = os.path.basename(path)
        self.data = data
        self.format = info.format
        self.format_details = dict(info.details)
        self._digests: Dict[str, str] = {}

    @property
    def size(self) -> int:
        return len(self.data)

    def digest(self, algorithm: str) -> str:
        """Lower-case hex digest (``md5``, ``sha1`` or ``sha256``), computed once."""
        if algorithm not in ("md5", "sha1", "sha256"):
            raise InternalError(f"unsupported digest {algorithm!r}")
        cached = self._digests.get(algorithm)
        if cached is None:
            if algorithm == "sha256":
                cached = hashlib.sha256(self.data).hexdigest()
            else:
                cached = hashlib.new(algorithm, self.data, usedforsecurity=False).hexdigest()
            self._digests[algorithm] = cached
        return cached

    @property
    def sha256(self) -> str:
        return self.digest("sha256")

    def require_format(self, *formats: str) -> None:
        """Raise :class:`UnsupportedBinaryError` unless the file is one of ``formats``."""
        unknown = [item for item in formats if item not in FORMATS]
        if not formats or unknown:
            raise InternalError(f"require_format needs known formats, got {list(formats)!r}")
        if self.format not in formats:
            wanted = ", ".join(formats)
            raise UnsupportedBinaryError(
                f"{self.name} is {self.format!r} data; this tool supports {wanted}",
                details={"format": self.format, "supported": list(formats)},
            )

    def describe(self) -> Dict[str, Any]:
        """Provenance for ``meta.inputs``: path, name, size, format and SHA-256."""
        return {"path": self.path, "name": self.name, "size": self.size, "format": self.format, "sha256": self.sha256}

    def __repr__(self) -> str:
        return f"LoadedBinary(path={self.path!r}, size={self.size}, format={self.format!r})"


# ---------------------------------------------------------------------------
# loading
# ---------------------------------------------------------------------------

def _is_link(info: os.stat_result) -> bool:
    if stat.S_ISLNK(info.st_mode):
        return True
    tag = getattr(info, "st_reparse_tag", 0)
    return bool(tag) and tag in _LINK_REPARSE_TAGS


def _check_policy(path: str, policy: LoadPolicy) -> str:
    mode = policy.mode
    if mode == FILE_ACCESS_DISABLED:
        raise AccessDeniedError(
            "file access is disabled: set BN_ORCH_ALLOWED_ROOTS to the directories the server may read "
            "(or BN_ORCH_ALLOW_ANY_PATH=1 to allow any path)"
        )
    try:
        real = os.path.realpath(path)
    except (OSError, ValueError) as exc:
        raise InvalidPathError(f"the path cannot be resolved: {exc}") from None
    if mode == FILE_ACCESS_RESTRICTED and not any(is_within(real, root) for root in policy.allowed_roots):
        raise AccessDeniedError("the path is outside the directories the server may read (BN_ORCH_ALLOWED_ROOTS)")
    return real


def _lstat(path: str) -> os.stat_result:
    try:
        return os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        raise MissingFileError(f"no file exists at {path}") from None
    except PermissionError:
        raise AccessDeniedError(f"the operating system denied access to {path}") from None
    except OSError as exc:
        raise InvalidPathError(f"{path} cannot be inspected: {exc.strerror or exc}") from None


def _open(path: str) -> int:
    flags = os.O_RDONLY
    for name in ("O_BINARY", "O_NOFOLLOW", "O_NONBLOCK", "O_NOCTTY", "O_CLOEXEC"):
        flags |= getattr(os, name, 0)
    try:
        return os.open(path, flags)
    except (FileNotFoundError, NotADirectoryError):
        raise MissingFileError(f"no file exists at {path}") from None
    except PermissionError:
        raise AccessDeniedError(f"the operating system denied access to {path}") from None
    except OSError as exc:
        if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", -1)):
            raise InvalidPathError(f"{path} is a symbolic link; links are not followed") from None
        raise InvalidPathError(f"{path} cannot be opened: {exc.strerror or exc}") from None


def _now_outside_error(path: str) -> AccessDeniedError:
    return AccessDeniedError(
        f"{path} changed while it was being opened and now leads outside the directories the server may read "
        "(BN_ORCH_ALLOWED_ROOTS); it was not analysed"
    )


def _now_leads_outside(path: str, policy: LoadPolicy) -> bool:
    """Whether ``path`` now resolves outside the roots (restricted policy only); checked before reporting an error.

    A directory of the path swapped for a link or junction after the containment check makes ``lstat`` and
    ``open`` reach a file outside the roots; their errors (missing, directory, device, link) would reveal that
    file's existence and type.  When the path now leads outside the roots the request is denied instead.
    """
    if policy.mode != FILE_ACCESS_RESTRICTED:
        return False
    try:
        real = os.path.realpath(path)
    except (OSError, ValueError):
        return False  # the original error stands
    return not any(is_within(real, root) for root in policy.allowed_roots)


def _confirm_opened(path: str, opened: os.stat_result, policy: LoadPolicy) -> None:
    """Close the window between the containment check and the open (restricted policy only).

    A directory of the path replaced by a link or junction in between would make the open reach a file outside
    the roots although the check passed (``O_NOFOLLOW`` and the ``lstat`` check guard the last component only).
    So the path is resolved again after the open: it must still lie inside the roots and lead to the very file
    that was opened.  The opened file cannot change any more; a path switched back after the open leads to a
    different file than the one opened.
    """
    if policy.mode != FILE_ACCESS_RESTRICTED:
        return
    try:
        real = os.path.realpath(path)
        current = os.stat(real)
    except (OSError, ValueError):
        raise InvalidPathError(f"{path} changed while it was being opened; it was not analysed") from None
    if not any(is_within(real, root) for root in policy.allowed_roots):
        raise _now_outside_error(path)
    if opened.st_ino and current.st_ino and (current.st_ino, current.st_dev) != (opened.st_ino, opened.st_dev):
        raise InvalidPathError(f"{path} changed while it was being opened; it was not analysed")


def _read_exact(handle: io.FileIO, size: int) -> bytes:
    chunks = []
    remaining = size
    while remaining > 0:
        chunk = handle.read(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    if remaining:
        raise InputError("the file became shorter while it was being read; it was not analysed")
    if handle.read(1):
        raise InputError("the file grew while it was being read; it was not analysed")
    if len(chunks) == 1:
        return chunks[0]
    return b"".join(chunks)


def load_binary(path: object, policy: LoadPolicy) -> LoadedBinary:
    """Read the file at ``path`` under ``policy`` (see the module documentation for the checks)."""
    text = validate_path_syntax(path)
    real = _check_policy(text, policy)
    try:
        before = _lstat(text)
        if _is_link(before):
            raise InvalidPathError(f"{text} is a symbolic link or junction; links are not followed")
        if stat.S_ISDIR(before.st_mode):
            raise InvalidPathError(f"{text} is a directory, not a file")
        if not stat.S_ISREG(before.st_mode):
            raise InvalidPathError(f"{text} is not a regular file (device, FIFO or socket)")
        fd = _open(text)
    except (InputError, AccessDeniedError):
        if _now_leads_outside(text, policy):
            raise _now_outside_error(text) from None
        raise
    try:
        after = os.fstat(fd)
        # Only the identity comparison precedes the containment re-check: it reveals nothing about the opened
        # file beyond "not the one inspected".  Type, link count and size are reported only for a file that is
        # confirmed to lie inside the roots.
        if before.st_ino and after.st_ino and (before.st_ino, before.st_dev) != (after.st_ino, after.st_dev):
            raise InvalidPathError(f"{text} was replaced while it was being opened; it was not analysed")
        _confirm_opened(text, after, policy)
        if not stat.S_ISREG(after.st_mode):
            raise InvalidPathError(f"{text} is not a regular file")
        if policy.refuse_hard_links and after.st_nlink > 1:
            raise AccessDeniedError(
                f"{text} has {after.st_nlink} hard links, and this server refuses files with more than one "
                "(BN_ORCH_REFUSE_HARD_LINKS): another name of the same file may lie outside the directories it may "
                "read; analyse a copy instead",
                details={"links": after.st_nlink},
            )
        size = after.st_size
        if size > policy.max_bytes:
            raise LimitExceededError(
                f"{text} is {size} bytes, above the file size limit of {policy.max_bytes} bytes "
                "(BN_ORCH_MAX_FILE_BYTES)",
                details={"size": size, "max_bytes": policy.max_bytes},
            )
        handle = io.FileIO(fd, "rb", closefd=True)
    except BaseException:
        os.close(fd)
        raise
    with handle:
        try:
            data = _read_exact(handle, size)
        except PermissionError:  # e.g. a byte-range lock held by another process (Windows)
            raise AccessDeniedError(f"the operating system denied reading {text}") from None
        except OSError as exc:  # e.g. EIO from a failing or removed drive
            raise InputError(f"{text} could not be read: {exc.strerror or exc}") from None
    return LoadedBinary(text, real, data)
