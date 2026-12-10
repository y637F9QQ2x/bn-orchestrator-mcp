"""Error taxonomy of the orchestrator.

Every error the orchestrator raises on purpose derives from
:class:`OrchestratorError` and carries a stable, machine-readable ``code``.
The codes that can appear in a result envelope (:data:`ENVELOPE_ERROR_CODES`)
are part of the public contract: clients and orchestrating models branch on
them, so a code never changes meaning.

=====================  ==========================================================
code                   meaning
=====================  ==========================================================
``invalid_input``      the arguments are malformed or out of range
``invalid_path``       the path is syntactically unacceptable or not a regular file
``file_not_found``     no file exists at the path
``access_denied``      file access is disabled, the path is outside the allowed
                       roots, or the operating system refused access
``unsupported_binary`` the file is readable but not a format the tool handles
``plugin_unavailable`` the plugin core needed by the tool is missing or broken
``analysis_failed``    the plugin core rejected the input (malformed data)
``limit_exceeded``     a size or count limit was hit (file, input or response)
``timeout``            the call ran out of time
``cancelled``          the client cancelled the call
``unknown_tool``       no tool of that name exists
``internal_error``     a defect in the orchestrator or an adapter
=====================  ==========================================================

Two classes are start-up errors that never reach an envelope:
:class:`ConfigError` (invalid environment configuration) and
:class:`RegistrationError` (a tool catalogue that violates the adapter
contract, such as two tools with one name).  Both make the server refuse to
start, loudly, instead of running half-configured.
"""

from __future__ import annotations

from typing import Any, Dict, Mapping, Optional, Tuple

__all__ = [
    "ENVELOPE_ERROR_CODES",
    "MAX_MESSAGE_CHARS",
    "AccessDeniedError",
    "AnalysisError",
    "CallCancelledError",
    "ConfigError",
    "DeadlineExceededError",
    "InputError",
    "InternalError",
    "InvalidPathError",
    "LimitExceededError",
    "MissingFileError",
    "OrchestratorError",
    "PluginUnavailableError",
    "RegistrationError",
    "ToolNotFoundError",
    "UnsupportedBinaryError",
    "clip_text",
]

#: Longest error message (in characters) placed in an envelope.
MAX_MESSAGE_CHARS = 2000
_CUT_MARK = " [...]"


def clip_text(text: str, limit: int = MAX_MESSAGE_CHARS) -> str:
    """``text`` shortened to at most ``limit`` characters; a cut is marked with ``[...]``."""
    if limit < len(_CUT_MARK) + 1:
        raise ValueError("limit is too small")
    if len(text) <= limit:
        return text
    return text[: limit - len(_CUT_MARK)] + _CUT_MARK


class OrchestratorError(Exception):
    """Base class of every error the orchestrator raises on purpose.

    ``message`` is a complete sentence for humans and models; ``details`` is
    an optional JSON-compatible mapping with machine-readable specifics (for
    example ``{"size": 300, "max_bytes": 256}``).
    """

    code = "internal_error"

    def __init__(self, message: str, *, details: Optional[Mapping[str, Any]] = None) -> None:
        text = str(message)
        super().__init__(text)
        self.message = text
        self.details: Dict[str, Any] = dict(details) if details else {}

    def to_dict(self) -> Dict[str, Any]:
        """The envelope ``error`` object: ``{"code", "message"}`` plus ``details`` when present."""
        payload: Dict[str, Any] = {"code": self.code, "message": clip_text(self.message)}
        if self.details:
            payload["details"] = dict(self.details)
        return payload


class InputError(OrchestratorError):
    """The arguments are malformed, of the wrong type or out of range."""

    code = "invalid_input"


class InvalidPathError(InputError):
    """The path is not acceptable: relative, traversing, a link, a directory, a device, ..."""

    code = "invalid_path"


class MissingFileError(InputError):
    """No file exists at the given path."""

    code = "file_not_found"


class AccessDeniedError(OrchestratorError):
    """File access is disabled, the path is outside the allowed roots, or the OS refused access."""

    code = "access_denied"


class UnsupportedBinaryError(OrchestratorError):
    """The file was read but is not a format (or architecture) the tool supports."""

    code = "unsupported_binary"


class PluginUnavailableError(OrchestratorError):
    """The plugin core a tool needs could not be located or imported."""

    code = "plugin_unavailable"

    def __init__(self, plugin_id: str, reason: str) -> None:
        super().__init__(f"plugin {plugin_id!r} is unavailable: {reason}", details={"plugin": plugin_id})
        self.plugin_id = plugin_id
        self.reason = reason


class AnalysisError(OrchestratorError):
    """The plugin core rejected the input: malformed, truncated or inconsistent data."""

    code = "analysis_failed"


class LimitExceededError(OrchestratorError):
    """A hard limit was hit: file size, argument size, item count or response size."""

    code = "limit_exceeded"


class DeadlineExceededError(OrchestratorError):
    """The call did not finish within its time limit."""

    code = "timeout"


class CallCancelledError(OrchestratorError):
    """The client cancelled the call while it was running."""

    code = "cancelled"


class ToolNotFoundError(OrchestratorError):
    """No tool of the requested name exists."""

    code = "unknown_tool"


class InternalError(OrchestratorError):
    """A defect in the orchestrator or an adapter (never a problem with the caller's input)."""

    code = "internal_error"


class ConfigError(OrchestratorError):
    """Invalid configuration (environment variables); the server refuses to start."""

    code = "config_error"


class RegistrationError(OrchestratorError):
    """The tool catalogue violates the adapter contract; the server refuses to start."""

    code = "registration_error"


#: Error codes that may appear in a result envelope, in documentation order.
ENVELOPE_ERROR_CODES: Tuple[str, ...] = (
    InputError.code,
    InvalidPathError.code,
    MissingFileError.code,
    AccessDeniedError.code,
    UnsupportedBinaryError.code,
    PluginUnavailableError.code,
    AnalysisError.code,
    LimitExceededError.code,
    DeadlineExceededError.code,
    CallCancelledError.code,
    ToolNotFoundError.code,
    InternalError.code,
)
