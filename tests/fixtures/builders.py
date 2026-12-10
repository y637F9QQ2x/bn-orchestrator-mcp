"""Builders for the synthetic binaries the tests use.

``tiny_pe.bin`` (bundled next to this file) is exactly :func:`build_tiny_pe`:
a 1024-byte PE32+ x86-64 console executable with one ``.text`` section whose
code is ``xor eax, eax; ret``.  Regenerate it with::

    python tests/fixtures/builders.py
"""

from __future__ import annotations

import os
import struct
from typing import Sequence

TINY_PE_NAME = "tiny_pe.bin"
TINY_PE_SHA256 = "d26e5ab8b0a40fc48b94c2028614e3b31bbd665ab58606664ceb1abf8aea157d"


def build_tiny_pe() -> bytes:
    """A minimal, valid PE32+ (AMD64) executable: headers in 0x200 bytes, one 0x200-byte .text section."""
    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)  # e_lfanew
    coff = struct.pack(
        "<HHIIIHH",
        0x8664,  # Machine: AMD64
        1,  # NumberOfSections
        0,  # TimeDateStamp (deterministic)
        0,  # PointerToSymbolTable
        0,  # NumberOfSymbols
        0xF0,  # SizeOfOptionalHeader (PE32+)
        0x0022,  # EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
    )
    optional = struct.pack(
        "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
        0x20B,  # Magic: PE32+
        14,
        0,  # linker version
        0x200,  # SizeOfCode
        0,  # SizeOfInitializedData
        0,  # SizeOfUninitializedData
        0x1000,  # AddressOfEntryPoint
        0x1000,  # BaseOfCode
        0x140000000,  # ImageBase
        0x1000,  # SectionAlignment
        0x200,  # FileAlignment
        6,
        0,  # OS version
        0,
        0,  # image version
        6,
        0,  # subsystem version
        0,  # Win32VersionValue
        0x2000,  # SizeOfImage
        0x200,  # SizeOfHeaders
        0,  # CheckSum
        3,  # Subsystem: Windows CUI
        0x8160,  # HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT | TERMINAL_SERVER_AWARE
        0x100000,
        0x1000,
        0x100000,
        0x1000,  # stack/heap reserve/commit
        0,  # LoaderFlags
        16,  # NumberOfRvaAndSizes
    ) + bytes(16 * 8)
    section = struct.pack(
        "<8sIIIIIIHHI",
        b".text",
        3,  # VirtualSize
        0x1000,  # VirtualAddress
        0x200,  # SizeOfRawData
        0x200,  # PointerToRawData
        0,
        0,
        0,
        0,
        0x60000020,  # CODE | EXECUTE | READ
    )
    headers = bytes(dos) + b"PE\0\0" + coff + optional + section
    assert len(optional) == 0xF0
    headers += bytes(0x200 - len(headers))
    code = b"\x31\xc0\xc3"  # xor eax, eax; ret
    return headers + code + bytes(0x200 - len(code))


def build_elf_header(bits: int = 64, little: bool = True, machine: int = 62, elf_type: int = 2) -> bytes:
    """An ELF file header only (52 or 64 bytes)."""
    order = "<" if little else ">"
    ident = b"\x7fELF" + bytes([1 if bits == 32 else 2, 1 if little else 2, 1]) + bytes(9)
    if bits == 32:
        rest = struct.pack(order + "HHIIIIIHHHHHH", elf_type, machine, 1, 0, 0, 0, 0, 52, 0, 0, 0, 0, 0)
    else:
        rest = struct.pack(order + "HHIQQQIHHHHHH", elf_type, machine, 1, 0, 0, 0, 0, 64, 0, 0, 0, 0, 0)
    return ident + rest


def build_macho_header(bits: int = 64, little: bool = True, cputype: int = 0x01000007) -> bytes:
    """A Mach-O header only (28 or 32 bytes)."""
    order = "<" if little else ">"
    magic = 0xFEEDFACF if bits == 64 else 0xFEEDFACE
    header = struct.pack(order + "IiiIIII", magic, cputype, 3, 2, 0, 0, 0)
    return header + (struct.pack(order + "I", 0) if bits == 64 else b"")


def build_fat_header(cputypes: Sequence[int], wide: bool = False) -> bytes:
    """A fat (universal) Mach-O header with one architecture entry per CPU type."""
    out = struct.pack(">II", 0xCAFEBABF if wide else 0xCAFEBABE, len(cputypes))
    for cpu in cputypes:
        if wide:
            out += struct.pack(">iiQQII", cpu, 0, 0x4000, 0x1000, 14, 0)
        else:
            out += struct.pack(">iiIII", cpu, 0, 0x4000, 0x1000, 14)
    return out


def build_java_class() -> bytes:
    """The first bytes of a Java class file (magic shared with fat Mach-O; version 52)."""
    return b"\xca\xfe\xba\xbe" + struct.pack(">HH", 0, 52) + bytes(16)


def write_fixtures(directory: str) -> str:
    path = os.path.join(directory, TINY_PE_NAME)
    with open(path, "wb") as handle:
        handle.write(build_tiny_pe())
    return path


if __name__ == "__main__":  # pragma: no cover - regeneration helper
    print(write_fixtures(os.path.dirname(os.path.abspath(__file__))))
