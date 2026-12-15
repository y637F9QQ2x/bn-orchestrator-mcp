"""Run-time configuration, read once from the environment at start-up.

Every knob has a safe default and a hard range; an invalid value is a
:class:`~bn_orchestrator.errors.ConfigError` that stops the server -- a typo
must never silently widen what the server may do.

=================================  ==============================================  ==========
variable                           meaning                                         default
=================================  ==============================================  ==========
``BN_ORCH_ALLOWED_ROOTS``          directories files may be read from              (none)
                                   (``os.pathsep``-separated absolute paths)
``BN_ORCH_ALLOW_ANY_PATH``         ``1`` to allow reading any absolute path         ``0``
``BN_ORCH_REFUSE_HARD_LINKS``      ``1`` to refuse files with more than one hard    ``0``
                                   link (another name may lie outside the roots)
``BN_ORCH_MAX_FILE_BYTES``         largest file a tool may read                    256 MiB
``BN_ORCH_MAX_DOCUMENT_BYTES``     largest text or JSON document (coverage file,   16 MiB
                                   log, patch file, FLIRT signatures) a tool
                                   parses whole into memory: parsed, such
                                   documents take up to ~50 times their size
``BN_ORCH_TOOL_TIMEOUT_S``         time limit of one tool call, in seconds         120
``BN_ORCH_MAX_CONCURRENCY``        tool calls running at the same time             4
``BN_ORCH_MAX_RESPONSE_BYTES``     largest JSON result returned                    2 MiB
``BN_ORCH_MAX_MESSAGE_BYTES``      largest JSON-RPC message accepted on stdin      64 MiB
``BN_ORCH_MAX_LIST_ITEMS``         longest list in a result before it is cut       10000
``BN_ORCH_MAX_STRING_CHARS``       longest string in a result before it is cut     262144
``BN_ORCH_TIMING``                 ``0`` to omit ``meta.elapsed_ms`` (fully        ``1``
                                   reproducible output)
``BN_ORCH_TOOL_NAME_STYLE``        ``dotted`` (``pe-triage.scan``) or               ``dotted``
                                   ``underscore`` (``pe-triage__scan``) for
                                   clients that reject dots in tool names
``BN_EXTENSIONS_PATH``             plugin search roots (see :mod:`.plugins`)        (none)
=================================  ==============================================  ==========

File access is fail-closed: unless ``BN_ORCH_ALLOWED_ROOTS`` or
``BN_ORCH_ALLOW_ANY_PATH`` is set, ``raw_bytes`` tools answer
``access_denied``.  The two settings are mutually exclusive.

A ``BN_EXTENSIONS_PATH`` entry that does not exist is not an error: it is
skipped and listed in ``missing_extension_paths`` (reported by
``orchestrator.status``), because a missing plugin must never stop the server
from listing its tools.  A relative entry is an error.
"""

from __future__ import annotations

import math
import os
from dataclasses import dataclass
from typing import Any, Dict, Mapping, Optional, Tuple

from . import plugins
from .envelope import Limits
from .errors import ConfigError
from .loader import DEFAULT_MAX_FILE_BYTES, LoadPolicy, normalize_root

__all__ = [
    "ENV_ALLOWED_ROOTS",
    "ENV_ALLOW_ANY_PATH",
    "ENV_MAX_CONCURRENCY",
    "ENV_MAX_DOCUMENT_BYTES",
    "ENV_MAX_FILE_BYTES",
    "ENV_MAX_LIST_ITEMS",
    "ENV_MAX_MESSAGE_BYTES",
    "ENV_MAX_RESPONSE_BYTES",
    "ENV_MAX_STRING_CHARS",
    "ENV_REFUSE_HARD_LINKS",
    "ENV_TIMING",
    "ENV_TOOL_NAME_STYLE",
    "ENV_TOOL_TIMEOUT",
    "TOOL_NAME_STYLES",
    "Config",
]

MIB = 1024 * 1024

ENV_ALLOWED_ROOTS = "BN_ORCH_ALLOWED_ROOTS"
ENV_ALLOW_ANY_PATH = "BN_ORCH_ALLOW_ANY_PATH"
ENV_REFUSE_HARD_LINKS = "BN_ORCH_REFUSE_HARD_LINKS"
ENV_MAX_FILE_BYTES = "BN_ORCH_MAX_FILE_BYTES"
ENV_MAX_DOCUMENT_BYTES = "BN_ORCH_MAX_DOCUMENT_BYTES"
ENV_TOOL_TIMEOUT = "BN_ORCH_TOOL_TIMEOUT_S"
ENV_MAX_CONCURRENCY = "BN_ORCH_MAX_CONCURRENCY"
ENV_MAX_RESPONSE_BYTES = "BN_ORCH_MAX_RESPONSE_BYTES"
ENV_MAX_MESSAGE_BYTES = "BN_ORCH_MAX_MESSAGE_BYTES"
ENV_MAX_LIST_ITEMS = "BN_ORCH_MAX_LIST_ITEMS"
ENV_MAX_STRING_CHARS = "BN_ORCH_MAX_STRING_CHARS"
ENV_TIMING = "BN_ORCH_TIMING"
ENV_TOOL_NAME_STYLE = "BN_ORCH_TOOL_NAME_STYLE"

TOOL_NAME_STYLES = ("dotted", "underscore")

# field -> (environment variable, minimum, maximum)
_INT_FIELDS: Dict[str, Tuple[str, int, int]] = {
    "max_file_bytes": (ENV_MAX_FILE_BYTES, 1, 2048 * MIB),
    "max_document_bytes": (ENV_MAX_DOCUMENT_BYTES, 64 * 1024, 1024 * MIB),
    "max_concurrency": (ENV_MAX_CONCURRENCY, 1, 64),
    "max_response_bytes": (ENV_MAX_RESPONSE_BYTES, 64 * 1024, 64 * MIB),
    "max_message_bytes": (ENV_MAX_MESSAGE_BYTES, 64 * 1024, 1024 * MIB),
    "max_list_items": (ENV_MAX_LIST_ITEMS, 1, 1_000_000),
    "max_string_chars": (ENV_MAX_STRING_CHARS, 256, 16 * MIB),
}
_TIMEOUT_RANGE = (1.0, 3600.0)
_TRUE = frozenset({"1", "true", "yes", "on"})
_FALSE = frozenset({"0", "false", "no", "off"})


def _parse_int(name: str, text: str) -> int:
    cleaned = text.strip().replace("_", "")
    # ASCII digits only (str.isdigit also accepts characters such as superscripts that int() refuses), and few
    # enough for int() (Python refuses strings of more than 4300 digits); every limit has at most 10 digits
    if not cleaned.isascii() or not cleaned.isdigit() or len(cleaned) > 20:
        raise ConfigError(f"{name} must be a non-negative decimal integer, not {text[:64]!r}")
    return int(cleaned)


def _parse_float(name: str, text: str) -> float:
    try:
        value = float(text.strip())
    except ValueError:
        raise ConfigError(f"{name} must be a number, not {text!r}") from None
    if not math.isfinite(value):
        raise ConfigError(f"{name} must be a finite number, not {text!r}")
    return value


def _is_fully_absolute(path: str, pathmod: Any = os.path) -> bool:
    """``os.path.isabs`` that also requires a drive (or UNC share) on Windows.

    Before Python 3.13 ``ntpath.isabs`` accepts a root-relative path such as
    ``\\samples``, whose drive is the one of the working directory at start-up.
    """
    if not pathmod.isabs(path):
        return False
    return pathmod.sep != "\\" or bool(pathmod.splitdrive(path)[0])


def _parse_bool(name: str, text: str) -> bool:
    value = text.strip().lower()
    if value in _TRUE:
        return True
    if value in _FALSE:
        return False
    raise ConfigError(f"{name} must be 1/0 (or true/false, yes/no, on/off), not {text!r}")


@dataclass(frozen=True)
class Config:
    """Validated configuration.  ``Config()`` is the safe default (file access disabled)."""

    extension_paths: Tuple[str, ...] = ()
    allowed_roots: Tuple[str, ...] = ()
    allow_any_path: bool = False
    refuse_hard_links: bool = False
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES
    max_document_bytes: int = 16 * MIB
    tool_timeout_s: float = 120.0
    max_concurrency: int = 4
    max_response_bytes: int = 2 * MIB
    max_message_bytes: int = 64 * MIB
    max_list_items: int = 10_000
    max_string_chars: int = 262_144
    include_timing: bool = True
    tool_name_style: str = "dotted"
    #: ``BN_EXTENSIONS_PATH`` entries that were skipped because they are not existing directories.
    missing_extension_paths: Tuple[str, ...] = ()

    def __post_init__(self) -> None:
        for name, (env, low, high) in _INT_FIELDS.items():
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
                raise ConfigError(f"{name} ({env}) must be an integer between {low} and {high}, not {value!r}")
        timeout = self.tool_timeout_s
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout):
            raise ConfigError(f"tool_timeout_s ({ENV_TOOL_TIMEOUT}) must be a number, not {timeout!r}")
        if not _TIMEOUT_RANGE[0] <= timeout <= _TIMEOUT_RANGE[1]:
            raise ConfigError(
                f"tool_timeout_s ({ENV_TOOL_TIMEOUT}) must be between {_TIMEOUT_RANGE[0]:g} and "
                f"{_TIMEOUT_RANGE[1]:g} seconds, not {timeout!r}"
            )
        object.__setattr__(self, "tool_timeout_s", float(timeout))
        for name in ("allow_any_path", "refuse_hard_links", "include_timing"):
            if not isinstance(getattr(self, name), bool):
                raise ConfigError(f"{name} must be a boolean")
        if self.tool_name_style not in TOOL_NAME_STYLES:
            raise ConfigError(
                f"tool_name_style ({ENV_TOOL_NAME_STYLE}) must be one of {', '.join(TOOL_NAME_STYLES)}, "
                f"not {self.tool_name_style!r}"
            )
        roots = []
        for root in self.allowed_roots:
            try:
                real = normalize_root(root)
            except ValueError as exc:
                raise ConfigError(f"{ENV_ALLOWED_ROOTS}: {exc}") from None
            if real not in roots:
                roots.append(real)
        object.__setattr__(self, "allowed_roots", tuple(roots))
        if roots and self.allow_any_path:
            raise ConfigError(f"{ENV_ALLOWED_ROOTS} and {ENV_ALLOW_ANY_PATH} cannot both be set")
        for name in ("extension_paths", "missing_extension_paths"):
            paths = []
            for path in getattr(self, name):
                if not isinstance(path, str) or not path.strip():
                    raise ConfigError("plugin search roots must be non-empty paths")
                paths.append(path)
            object.__setattr__(self, name, tuple(paths))

    # -- derived views ------------------------------------------------------

    @property
    def file_access(self) -> str:
        """``disabled``, ``restricted`` (allowed roots) or ``unrestricted``."""
        return self.load_policy().mode

    def load_policy(self) -> LoadPolicy:
        return LoadPolicy(self.max_file_bytes, self.allowed_roots, self.allow_any_path, self.refuse_hard_links)

    def limits(self) -> Limits:
        return Limits(
            max_list_items=self.max_list_items,
            max_string_chars=self.max_string_chars,
            max_response_bytes=self.max_response_bytes,
        )

    def summary(self) -> Dict[str, Any]:
        """JSON-compatible description (reported by ``orchestrator.status``)."""
        return {
            "file_access": self.file_access,
            "allowed_roots": list(self.allowed_roots),
            "refuse_hard_links": self.refuse_hard_links,
            "max_file_bytes": self.max_file_bytes,
            "max_document_bytes": self.max_document_bytes,
            "tool_timeout_s": self.tool_timeout_s,
            "max_concurrency": self.max_concurrency,
            "max_response_bytes": self.max_response_bytes,
            "max_message_bytes": self.max_message_bytes,
            "max_list_items": self.max_list_items,
            "max_string_chars": self.max_string_chars,
            "include_timing": self.include_timing,
            "tool_name_style": self.tool_name_style,
            "extension_paths": list(self.extension_paths),
            "missing_extension_paths": list(self.missing_extension_paths),
        }

    # -- construction from the environment ---------------------------------

    @classmethod
    def from_env(cls, environ: Optional[Mapping[str, str]] = None) -> "Config":
        """Build the configuration from ``environ`` (default: ``os.environ``)."""
        env: Mapping[str, str] = os.environ if environ is None else environ

        def get(name: str) -> Optional[str]:
            value = env.get(name)
            if value is None or not value.strip():
                return None
            return value

        for entry in (env.get(plugins.ENV_EXTENSIONS_PATH) or "").split(os.pathsep):
            entry = entry.strip()
            if entry and not _is_fully_absolute(entry):
                raise ConfigError(f"{plugins.ENV_EXTENSIONS_PATH} entry {entry!r} is not an absolute path")
        kwargs: Dict[str, Any] = {
            "extension_paths": plugins.search_paths_from_env(env, strict=True),
            "missing_extension_paths": plugins.missing_search_paths(env),
        }
        roots = get(ENV_ALLOWED_ROOTS)
        if roots is not None:
            entries = tuple(item.strip() for item in roots.split(os.pathsep) if item.strip())
            for entry in entries:
                if not _is_fully_absolute(entry):
                    raise ConfigError(f"{ENV_ALLOWED_ROOTS} entry {entry!r} is not an absolute path")
            kwargs["allowed_roots"] = entries
        flag = get(ENV_ALLOW_ANY_PATH)
        if flag is not None:
            kwargs["allow_any_path"] = _parse_bool(ENV_ALLOW_ANY_PATH, flag)
        links = get(ENV_REFUSE_HARD_LINKS)
        if links is not None:
            kwargs["refuse_hard_links"] = _parse_bool(ENV_REFUSE_HARD_LINKS, links)
        for name, (variable, _low, _high) in _INT_FIELDS.items():
            text = get(variable)
            if text is not None:
                kwargs[name] = _parse_int(variable, text)
        timeout = get(ENV_TOOL_TIMEOUT)
        if timeout is not None:
            kwargs["tool_timeout_s"] = _parse_float(ENV_TOOL_TIMEOUT, timeout)
        timing = get(ENV_TIMING)
        if timing is not None:
            kwargs["include_timing"] = _parse_bool(ENV_TIMING, timing)
        style = get(ENV_TOOL_NAME_STYLE)
        if style is not None:
            kwargs["tool_name_style"] = style.strip().lower()
        return cls(**kwargs)
