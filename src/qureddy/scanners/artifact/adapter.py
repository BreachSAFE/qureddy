# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Bounded adapter for the external ``cbomkit-theia`` artifact scanner.

    structured source ──▶ list-form argv ──▶ bounded subprocess
          │                                      │
          └── target validation                  ├── stdout: CycloneDX CBOM
                                                 └── stderr/status: failure

Theia already owns artifact discovery and CycloneDX serialization.  QuReddy
therefore validates and carries the document as opaque bytes; it does not
reclassify components into a second crypto model or silently turn a tool
failure into a successful scan.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
from functools import cached_property
from pathlib import Path

from qureddy.core.contracts import (
    Capability,
    CollectionFailure,
    CollectionFailureKind,
    CollectionResult,
    ScanSource,
    SourceKind,
)
from qureddy.core.targets import _is_internal_host
from qureddy.scanners.common.process import run_bounded

_DEFAULT_OUTPUT_LIMIT = 32 * 1024 * 1024
_ERROR_DETAIL_LIMIT = 4096
_DEFAULT_REGISTRY_HOST = "registry-1.docker.io"
_IMAGE_REFERENCE = re.compile(
    r"^(?:[A-Za-z0-9][A-Za-z0-9./:@_-]{0,4095}|"
    r"\[[0-9A-Fa-f:.%]+\](?::[0-9]{1,5})?/[A-Za-z0-9][A-Za-z0-9./:@_-]{0,4095})$"
)


class CbomkitTheiaAdapter:
    """Run one validated Theia ``dir`` or ``image`` scan.

    The executable is optional, like ``ike-scan``.  ``QUREDDY_THEIA`` may
    select an explicit binary; otherwise PATH resolution is used.  Every
    invocation uses ``shell=False``, a closed stdin, a wall-clock deadline,
    and a combined stdout/stderr byte budget.
    """

    tool_id = "cbomkit-theia"
    capabilities = frozenset({Capability.CONTAINER_IMAGE, Capability.FILESYSTEM_DIRECTORY})

    def __init__(
        self,
        binary_name: str | None = None,
        *,
        output_limit: int = _DEFAULT_OUTPUT_LIMIT,
    ) -> None:
        """Configure binary discovery and the maximum captured output size."""
        if output_limit < 1:
            raise ValueError("output_limit must be at least 1")
        self._binary_name = binary_name or os.environ.get("QUREDDY_THEIA", "cbomkit-theia")
        self._output_limit = output_limit

    @cached_property
    def _binary(self) -> str | None:
        """Resolve the configured executable once for this adapter instance."""
        candidate = Path(self._binary_name).expanduser()
        if candidate.is_absolute():
            return str(candidate) if candidate.is_file() and os.access(candidate, os.X_OK) else None
        return shutil.which(self._binary_name)

    @cached_property
    def version(self) -> str:
        """Return the declared version, or ``unknown`` for an unversioned binary.

        Theia exposes no ``--version`` command.  Container builds therefore
        inject the pinned source version through ``QUREDDY_THEIA_VERSION``;
        native installations remain honest and report ``unknown``.
        """
        declared = os.environ.get("QUREDDY_THEIA_VERSION")
        if declared:
            return declared
        if self._binary is None:
            return "unknown"
        return "unknown"

    def available(self) -> bool:
        """Return whether the configured executable is present and executable."""
        return self._binary is not None

    def run(
        self, source: ScanSource, *, timeout_seconds: int, block_internal: bool = False
    ) -> CollectionResult:
        """Run Theia and return its validated CycloneDX bytes or typed failure."""
        prepared = self._prepare(source, block_internal=block_internal)
        if isinstance(prepared, CollectionResult):
            return prepared
        mode, binary = prepared
        return self._execute(binary, mode, source.locator, timeout_seconds=timeout_seconds)

    def _prepare(
        self, source: ScanSource, *, block_internal: bool
    ) -> tuple[str, str] | CollectionResult:
        """Validate source and resolve the executable before child-process work."""
        mode = _mode_for(source)
        if mode is None:
            return self._failure(
                CollectionFailureKind.UNSUPPORTED, "source is not a Theia artifact"
            )
        if not self.available():
            return self._failure(CollectionFailureKind.UNAVAILABLE, "cbomkit-theia is unavailable")
        validation_error = _validate_reference(source, mode, block_internal=block_internal)
        if validation_error is not None:
            return self._failure(CollectionFailureKind.MALFORMED, validation_error)
        binary = self._binary
        if binary is None:  # The availability check above is a typed race-safe guard.
            return self._failure(CollectionFailureKind.UNAVAILABLE, "cbomkit-theia is unavailable")
        return mode, binary

    def _execute(
        self, binary: str, mode: str, locator: str, *, timeout_seconds: int
    ) -> CollectionResult:
        """Execute a prepared request and validate only its stdout document."""
        try:
            output = run_bounded(
                [binary, mode, locator],
                timeout_seconds=timeout_seconds,
                output_limit=self._output_limit,
            )
        except OSError as exc:
            return self._failure(CollectionFailureKind.EXECUTION, str(exc))
        if output.timed_out:
            return self._failure(CollectionFailureKind.TIMEOUT, "cbomkit-theia timed out")
        if output.output_limited:
            return self._failure(
                CollectionFailureKind.MALFORMED, "cbomkit-theia output exceeded limit"
            )
        if output.return_code != 0:
            return self._failure(
                CollectionFailureKind.EXECUTION,
                _with_stderr_detail("cbomkit-theia exited nonzero", output.stderr),
            )
        empty_output = not output.stdout.strip()
        error = (
            "cbomkit-theia returned empty stdout" if empty_output else _validate_cbom(output.stdout)
        )
        if error is not None:
            return self._failure(
                CollectionFailureKind.EXECUTION
                if empty_output
                else CollectionFailureKind.MALFORMED,
                _with_stderr_detail(error, output.stderr),
            )
        return CollectionResult(
            collector=self.tool_id,
            collector_version=self.version,
            artifact_cbom=output.stdout,
        )

    def _failure(self, kind: CollectionFailureKind, message: str) -> CollectionResult:
        """Return a typed failure without exposing unbounded tool output."""
        return CollectionResult(
            collector=self.tool_id,
            collector_version=self.version,
            failure=CollectionFailure(kind=kind, message=message),
        )


def _mode_for(source: ScanSource) -> str | None:
    """Map the source vocabulary to Theia's two artifact subcommands."""
    return {
        SourceKind.CONTAINER_IMAGE: "image",
        SourceKind.FILESYSTEM_DIRECTORY: "dir",
    }.get(source.kind)


def _validate_reference(
    source: ScanSource, mode: str, *, block_internal: bool = False
) -> str | None:
    """Reject impossible or unsafe references before invoking Theia."""
    if not source.locator or source.locator != source.locator.strip():
        return "Theia reference must be non-empty and have no surrounding whitespace"
    if mode == "dir":
        return _validate_directory_reference(source.locator)
    return _validate_image_reference(source.locator, block_internal=block_internal)


def _validate_directory_reference(locator: str) -> str | None:
    """Validate a local directory without applying registry policy."""
    path = Path(locator).expanduser()
    if not path.is_dir():
        return "Theia directory reference is not a directory"
    if not os.access(path, os.R_OK | os.X_OK):
        return "Theia directory reference is not readable"
    return None


def _validate_image_reference(reference: str, *, block_internal: bool) -> str | None:
    """Validate an OCI reference and, when enabled, its registry addresses."""
    if reference.startswith("/") or not _IMAGE_REFERENCE.fullmatch(reference):
        return "Theia image reference is not a valid OCI reference"
    if block_internal:
        return _validate_registry_target(reference)
    return None


def _validate_registry_target(reference: str) -> str | None:
    """Resolve an image registry and reject addresses inside the SSRF boundary."""
    host = _registry_host(reference)
    if _is_internal_host(host):
        return _internal_registry_message(host)
    try:
        addresses = _resolved_addresses(host)
    except socket.gaierror as exc:
        return f"cannot resolve image registry host {host!r} while internal-target guard is enabled: {exc}"
    if not addresses:
        return f"image registry host {host!r} resolved to no addresses"
    for address in addresses:
        if _is_internal_host(address):
            return _internal_registry_message(host, address)
    return None


def _resolved_addresses(host: str) -> set[str]:
    """Return address strings from the registry DNS result."""
    addresses: set[str] = set()
    for info in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM):
        sockaddr = info[4]
        if isinstance(sockaddr, tuple) and sockaddr and isinstance(sockaddr[0], str):
            addresses.add(sockaddr[0])
    return addresses


def _registry_host(reference: str) -> str:
    """Extract the registry host using OCI's default-registry rule."""
    authority, separator, _ = reference.partition("/")
    if not separator or not _has_explicit_registry(authority):
        return _DEFAULT_REGISTRY_HOST
    if authority.startswith("["):
        return authority[1 : authority.index("]")]
    return authority.rsplit(":", 1)[0] if authority.count(":") == 1 else authority


def _has_explicit_registry(authority: str) -> bool:
    """Return whether an OCI first component identifies a registry authority."""
    return "." in authority or ":" in authority or authority == "localhost"


def _internal_registry_message(host: str, address: str | None = None) -> str:
    """Build the stable diagnostic for a blocked registry authority."""
    resolved = f" resolving to {address!r}" if address is not None else ""
    return (
        f"image registry host {host!r}{resolved} is internal, link-local, or metadata; "
        "blocked by the internal-target guard (unset QUREDDY_BLOCK_INTERNAL_TARGETS to allow it)"
    )


def _validate_cbom(document: bytes) -> str | None:
    """Require a JSON CycloneDX document before returning it to a caller."""
    try:
        payload = json.loads(document)
    except (UnicodeDecodeError, json.JSONDecodeError):  # fmt: skip
        return "cbomkit-theia stdout is not valid JSON"
    if not isinstance(payload, dict) or payload.get("bomFormat") != "CycloneDX":
        return "cbomkit-theia stdout is not a CycloneDX document"
    if not isinstance(payload.get("specVersion"), str):
        return "CycloneDX document has no specVersion"
    return None


def _with_stderr_detail(message: str, stderr: bytes) -> str:
    """Attach a bounded tool diagnostic without making it part of CBOM stdout."""
    detail = stderr.decode("utf-8", errors="replace").strip()
    if not detail:
        return message
    if len(detail) > _ERROR_DETAIL_LIMIT:
        detail = f"{detail[:_ERROR_DETAIL_LIMIT]}… [truncated]"
    return f"{message}; tool stderr: {detail}"
