# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Runtime dependencies, commands and recorded probe results.

Local checks -> OpenSSLDependency -> capability output and scan provenance
Command execution -> ProbeResult -> recorded evidence
"""

from __future__ import annotations

from operator import is_none

from pydantic import BaseModel, ConfigDict, Field, SerializerFunctionWrapHandler, model_serializer

from qureddy.core.vocabulary import FailureCategory  # noqa: TC001

FROZEN = ConfigDict(frozen=True, extra="forbid")
OPENSSL_SUPPORT_FIELDS = frozenset({"supports_tls13_groups", "supports_x25519mlkem768"})


class OpenSSLDependency(BaseModel):
    """Local OpenSSL dependency metadata captured during capability check."""

    model_config = FROZEN

    name: str = "openssl"
    path: str | None = None
    version: str | None = None
    supports_tls13_groups: bool = False
    supports_x25519mlkem768: bool = False
    failure_category: FailureCategory | None = None
    confidence_note: str | None = Field(default=None, exclude_if=is_none)

    # Keep the return type static. A runtime dict annotation replaces the model's JSON schema.
    @model_serializer(mode="wrap")
    def _measured_support(self, handler: SerializerFunctionWrapHandler):  # type: (...) -> dict[str, object]
        """Only an explicit group check supplies evidence for a negative support claim."""
        record: dict[str, object] = handler(self)
        for field in OPENSSL_SUPPORT_FIELDS - self.model_fields_set:
            record.pop(field, None)
        return record


class ExternalToolDependency(BaseModel):
    """Executable-backed scanner dependency captured as result provenance."""

    model_config = FROZEN

    name: str
    path: str | None = None
    version: str | None = None
    failure_category: FailureCategory | None = None


RuntimeDependency = OpenSSLDependency | ExternalToolDependency


class ProbeCommand(BaseModel):
    """Subprocess command issued for a single probe."""

    model_config = FROZEN

    executable: str
    args: tuple[str, ...]
    timeout_seconds: int
    redacted: bool = False


class ProbeResult(BaseModel):
    """Outcome of a single local probe invocation."""

    model_config = FROZEN

    command: ProbeCommand
    return_code: int
    stdout_sha256: str
    stderr_sha256: str
    parser_input: str = Field(default="", exclude=True, repr=False)
    stdout_excerpt: str = ""
    stderr_excerpt: str = ""
    duration_ms: int
    attempt_number: int = 1
    failure_category: FailureCategory | None = None
