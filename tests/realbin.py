"""Access to real system binaries -- only when explicitly enabled.

System binaries differ between machines and CI runners, so tests that read
them are opt-in: set ``BN_ORCH_REAL_BINARIES=1``.  CI never sets it; the
bundled synthetic fixtures provide the coverage there.
"""

from __future__ import annotations

import os
import sys
from typing import List

import pytest

ENV_REAL_BINARIES = "BN_ORCH_REAL_BINARIES"

requires_real_binaries = pytest.mark.skipif(
    not os.environ.get(ENV_REAL_BINARIES),
    reason=f"reads uncontrolled system binaries; set {ENV_REAL_BINARIES}=1 to run",
)

_CANDIDATES = {
    "win32": [
        os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", name)
        for name in ("notepad.exe", "kernel32.dll", "ntdll.dll")
    ],
    "darwin": ["/bin/ls", "/usr/bin/true", "/bin/sh"],
    "linux": ["/bin/ls", "/usr/bin/true", "/bin/sh"],
}

#: The container format system binaries have on each platform.
NATIVE_FORMATS = {"win32": ("pe",), "darwin": ("macho", "macho_fat"), "linux": ("elf",)}


def system_binaries() -> List[str]:
    """Existing regular, non-link system binaries of the running platform (may be empty)."""
    platform = "linux" if sys.platform.startswith("linux") else sys.platform
    found = []
    for path in _CANDIDATES.get(platform, []):
        if os.path.isfile(path) and not os.path.islink(path):
            found.append(os.path.realpath(path))
    return found
