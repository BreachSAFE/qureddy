# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Runtime dependencies, commands and recorded probe results."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from qureddy.core.vocabulary import FailureCategory  # noqa: TC001

FROZEN = ConfigDict(frozen=True, extra="forbid")


class OpenSSLDependency(BaseModel):
    """Local OpenSSL dependency metadata captured during capability check."""

    model_config = FROZEN

    name: str = "openssl"
    path: str | None = None
    version: str | None = None
    supports_tls13_groups: bool = False
    supports_x25519mlkem768: bool = False
    failure_category: FailureCategory | None = None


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
