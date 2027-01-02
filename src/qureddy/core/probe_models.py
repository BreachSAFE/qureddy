# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Runtime dependencies and commands → probe results.

Build provenance and scan timing → run metadata shared by all reports.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated

from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    SerializerFunctionWrapHandler,
    ValidationInfo,
    model_serializer,
)

from qureddy import __version__ as _version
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


def _runtime_dependency(value: object, info: ValidationInfo) -> object:
    """Use the owning scanner to disambiguate saved dependencies without TLS capability fields."""
    scan = info.data.get("scan") if info.data else None
    # IKE records both ike-scan and its OpenSSL adapter as external tools.
    # A certificate import can have an identical OpenSSL record with a different role.
    if isinstance(value, dict) and isinstance(scan, ScanMetadata) and scan.scanner_name == "ike":
        return ExternalToolDependency.model_validate(value)
    return value


RuntimeDependency = Annotated[
    OpenSSLDependency | ExternalToolDependency, BeforeValidator(_runtime_dependency)
]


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
    # Sender alternatives from this Main Mode attempt, when independently recorded.
    ike_main_offers: tuple[str, ...] = Field(default=(), exclude_if=lambda offers: not offers)
    parser_input: str = Field(default="", exclude=True, repr=False)
    stdout_excerpt: str = ""
    stderr_excerpt: str = ""
    duration_ms: int
    attempt_number: int = 1
    failure_category: FailureCategory | None = None


class ScanProvenance(BaseModel):
    """Advisory build identity; absent context remains explicitly null."""

    model_config = FROZEN

    distribution: str
    source_revision: str | None = None
    source_dirty: bool | None = None
    container_digest: str | None = None


class ScanMetadata(BaseModel):
    """Run-level metadata. Built once at end-of-scan."""

    model_config = FROZEN

    scan_id: str
    started_at: datetime
    completed_at: datetime
    scanner_name: str = "tls"
    scanner_version: str = _version
    status: str
    transport_mode: str | None = Field(default=None, exclude_if=lambda value: value is None)
    starttls_mode: str | None = Field(default=None, exclude_if=lambda value: value is None)
    total_attempts: int = 1
    duration_ms: int | None = Field(default=None, ge=0, exclude_if=lambda value: value is None)
    provenance: ScanProvenance | None = Field(default=None, exclude_if=lambda value: value is None)
