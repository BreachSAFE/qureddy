# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Bounded ike-scan -> stdout for evidence, stderr for diagnostics -> probe result."""

from __future__ import annotations

import hashlib
import shutil
from dataclasses import dataclass, replace
from functools import cached_property, partial
from pathlib import Path
from urllib.parse import urlparse

from qureddy.core.contracts import (
    Capability,
    CollectionFailure,
    CollectionFailureKind,
    ScanSource,
    SourceKind,
)
from qureddy.core.ike_vendor_id import redact_vendor_ids
from qureddy.core.logging import get_logger
from qureddy.core.models import (
    Evidence,
    ExternalToolDependency,
    FailureCategory,
    ProbeCommand,
    ProbeResult,
)
from qureddy.scanners.common.process import ProcessOutput, run_bounded
from qureddy.scanners.ike.evidence import response_evidence as _response_evidence
from qureddy.scanners.ike.main_capture import observe_local_main
from qureddy.scanners.ike.parser import ParsedIKEResponse, parse_ike_scan_output
from qureddy.scanners.ike.psk import is_pskcrack_artifact, temporary_pskcrack_path
from qureddy.scanners.ike.types import IKEMode, IKEParseStatus

_LOG = get_logger(__name__)
_DEFAULT_OUTPUT_LIMIT = 256 * 1024
_EXCERPT_LIMIT = 4096
_DEFAULT_BACKOFF = 1.5
_MAX_PORT = 65535


@dataclass(frozen=True, slots=True)
class IkeProbeResult:
    """One mode-level adapter outcome before the scanner assembles ScanResult."""

    evidence: tuple[Evidence, ...] = ()
    failure: CollectionFailure | None = None


def _digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _decode(value: bytes) -> str:
    return value.decode("utf-8", errors="replace")


def _redact_stream(stream: bytes) -> bytes:
    """Preserve unrelated bytes, including invalid UTF-8, in the diagnostic digest."""
    text = stream.decode("utf-8", errors="surrogateescape")
    return redact_vendor_ids(text).encode("utf-8", errors="surrogateescape")


def _redacted_output(output: ProcessOutput) -> ProcessOutput:
    """Even failed and truncated invocations can contain stable identifiers."""
    return replace(
        output, stdout=_redact_stream(output.stdout), stderr=_redact_stream(output.stderr)
    )


class IkeScanAdapter:
    """Single subprocess boundary for the optional ``ike-scan`` executable."""

    tool_id = "ike-scan"
    capabilities = frozenset({Capability.IKE_ENDPOINT})

    def __init__(
        self,
        binary_name: str = "ike-scan",
        *,
        source_port: int = 0,
        verify_main: bool = False,
        retry: int = 2,
        output_limit: int = _DEFAULT_OUTPUT_LIMIT,
    ) -> None:
        """Configure the executable, source port, retry count, and output bound."""
        if not 0 <= source_port <= _MAX_PORT:
            raise ValueError("source_port must be in range 0..65535")
        if retry < 1:
            raise ValueError("retry must be at least 1")
        if output_limit < 1:
            raise ValueError("output_limit must be at least 1")
        self._binary_name = binary_name
        self._source_port = source_port
        self._verify_main = verify_main
        self._retry = retry
        self._output_limit = output_limit

    @cached_property
    def _binary(self) -> str | None:
        return shutil.which(self._binary_name)

    @cached_property
    def version(self) -> str:
        """Return the bounded, first-line tool version or ``unknown``."""
        if self._binary is None:
            return "unknown"
        try:
            output = run_bounded([self._binary, "--version"], timeout_seconds=5, output_limit=4096)
        except OSError:
            return "unknown"
        if output.return_code != 0 or output.timed_out or output.output_limited:
            return "unknown"
        version_stream = output.stdout or output.stderr
        first_line = _decode(version_stream).splitlines()
        return first_line[0].removeprefix("ike-scan ").strip() if first_line else "unknown"

    def available(self) -> bool:
        """Return whether the configured executable resolves on PATH."""
        return self._binary is not None

    def dependency(self) -> ExternalToolDependency:
        """Describe the exact external runtime used by this adapter."""
        if not self.available():
            failure = FailureCategory.LOCAL_IKE_SCAN_MISSING
        elif self.version == "unknown":
            failure = FailureCategory.LOCAL_IKE_SCAN_BROKEN
        else:
            failure = None
        return ExternalToolDependency(
            name=self.tool_id,
            path=self._binary,
            version=self.version if self.available() else None,
            failure_category=failure,
        )

    def run(self, source: ScanSource, *, timeout_seconds: int) -> IkeProbeResult:
        """Run one mode and return probe facts for the owning IKE scanner."""
        if source.kind is not SourceKind.ENDPOINT or source.protocol != "ike":
            return self._failure(CollectionFailureKind.UNSUPPORTED, "source is not an IKE endpoint")
        if self._binary is None:
            return self._failure(CollectionFailureKind.UNAVAILABLE, "ike-scan is unavailable")
        try:
            mode = IKEMode(source.metadata["mode"])
            asset_id = source.metadata["asset_id"]
            nat_t = source.metadata.get("nat_t") == "true"
            parsed = urlparse(source.locator)
            host = parsed.hostname
            port = parsed.port
            if host is None or port is None:
                raise ValueError("IKE source has no endpoint")
        except (KeyError, ValueError):  # fmt: skip  # retain parentheses for the pylint parser
            return self._failure(CollectionFailureKind.MALFORMED, "invalid IKE source metadata")
        try:
            response, probe_result, output, psk_hash_exposed = self._invoke(
                mode, host=host, port=port, nat_t=nat_t, timeout=timeout_seconds
            )
        except ValueError as exc:
            return self._failure(CollectionFailureKind.MALFORMED, str(exc))
        except OSError as exc:
            return self._failure(CollectionFailureKind.EXECUTION, str(exc))
        evidence = tuple(
            _response_evidence(
                response,
                asset_id=asset_id,
                source=self._source_name,
                probe_result=probe_result,
                nat_t=nat_t,
                psk_hash_exposed=psk_hash_exposed,
            )
        )
        failure = _process_failure(output)
        return IkeProbeResult(evidence=evidence, failure=failure)

    @property
    def _source_name(self) -> str:
        return f"ike-scan/{self.version}"

    def _invoke(
        self, mode: IKEMode, *, host: str, port: int, nat_t: bool, timeout: int
    ) -> tuple[ParsedIKEResponse, ProbeResult, ProcessOutput, bool]:
        """Execute and parse one bounded mode probe."""
        binary = self._require_binary()
        with temporary_pskcrack_path(enabled=mode is IKEMode.IKEV1_AGGRESSIVE) as psk_path:
            argv = self._argv(
                mode, host=host, port=port, nat_t=nat_t, timeout=timeout, psk_path=psk_path
            )
            send = partial(
                run_bounded, argv, timeout_seconds=timeout + 2, output_limit=self._output_limit
            )
            offers: tuple[str, ...] = ()
            if self._verify_main and mode is IKEMode.IKEV1_MAIN:
                output, offers = observe_local_main(
                    send, host=host, port=port, source=self._source_port, nat_t=nat_t
                )
            else:
                output = send()
            psk_hash_exposed = psk_path is not None and is_pskcrack_artifact(psk_path)
        command_args = tuple(
            "--pskcrack=<private-temp>" if arg.startswith("--pskcrack=") else arg
            for arg in argv[1:]
        )
        response = _process_response(mode, output=output, text=_decode(output.stdout))
        output = _redacted_output(output)
        text = _decode(output.stdout)
        category = _output_failure_category(
            output, response=response, binary_usable=self.version != "unknown"
        )
        probe_result = ProbeResult(
            command=ProbeCommand(
                executable=binary,
                args=command_args,
                timeout_seconds=timeout + 2,
                redacted=psk_path is not None,
            ),
            return_code=output.return_code,
            stdout_sha256=_digest(output.stdout),
            stderr_sha256=_digest(output.stderr),
            ike_main_offers=offers,
            parser_input=text,
            stdout_excerpt=text[:_EXCERPT_LIMIT],
            stderr_excerpt=_decode(output.stderr)[:_EXCERPT_LIMIT],
            duration_ms=output.duration_ms,
            failure_category=category,
        )
        _log_attempt(response, output, port=port, nat_t=nat_t, psk_hash_exposed=psk_hash_exposed)
        return response, probe_result, output, psk_hash_exposed

    def _argv(
        self,
        mode: IKEMode,
        *,
        host: str,
        port: int,
        nat_t: bool,
        timeout: int,
        psk_path: Path | None = None,
    ) -> list[str]:
        """Build one list-form invocation with explicit transport settings."""
        binary = self._require_binary()
        retry_window = sum(_DEFAULT_BACKOFF**attempt for attempt in range(self._retry))
        initial_timeout_ms = max(100, int(timeout * 1000 / retry_window))
        argv = [
            binary,
            "--retry",
            str(self._retry),
            "--timeout",
            str(initial_timeout_ms),
            "--backoff",
            str(_DEFAULT_BACKOFF),
        ]
        if nat_t:
            argv.append("--nat-t")
        # Zero is ike-scan's explicit ephemeral-port request. Preserve it so a
        # normal unprivileged scan does not manufacture a bind failure on UDP/500.
        source_port = self._source_port
        argv.extend(("--sport", str(source_port), "--dport", str(port), "--multiline"))
        if mode is IKEMode.IKEV1_AGGRESSIVE:
            argv.append("--aggressive")
            if psk_path is not None:
                argv.append(f"--pskcrack={psk_path}")
        elif mode is IKEMode.IKEV2:
            argv.append("--ikev2")
        argv.append(host)
        return argv

    def _require_binary(self) -> str:
        """Return the resolved executable after the availability guard."""
        if self._binary is None:
            raise FileNotFoundError(self._binary_name)
        return self._binary

    def _failure(self, kind: CollectionFailureKind, message: str) -> IkeProbeResult:
        """Return one typed probe failure without exposing unbounded tool output."""
        return IkeProbeResult(failure=CollectionFailure(kind=kind, message=message))


def _log_attempt(
    response: ParsedIKEResponse,
    output: ProcessOutput,
    *,
    port: int,
    nat_t: bool,
    psk_hash_exposed: bool,
) -> None:
    """Pair the exit status and the responder's notification without logging packet data."""
    _LOG.debug(
        "ike_scan.completed",
        mode=response.mode.value,
        port=port,
        nat_t=nat_t,
        return_code=output.return_code,
        status=response.status.value,
        notify_code=response.notify_code,
        stdout_bytes=len(output.stdout),
        stderr_bytes=len(output.stderr),
        psk_hash_exposed=psk_hash_exposed,
    )


def _output_failure_category(
    output: ProcessOutput,
    *,
    response: ParsedIKEResponse | None = None,
    binary_usable: bool = True,
) -> FailureCategory | None:
    """Map bounded process state onto the stable scan failure vocabulary."""
    if output.timed_out:
        return FailureCategory.IKE_PROBE_TIMEOUT
    if output.output_limited:
        return FailureCategory.IKE_OUTPUT_LIMIT
    if output.return_code == 0:
        return _completed_failure_category(response)
    return _nonzero_failure_category(output, binary_usable=binary_usable)


def _completed_failure_category(response: ParsedIKEResponse | None) -> FailureCategory | None:
    """Classify a zero-exit response without turning silence into a tool failure."""
    if response is not None and response.status is IKEParseStatus.NO_RESPONSE:
        return FailureCategory.IKE_TARGET_NO_RESPONSE
    if response is not None and response.status is IKEParseStatus.UNBOUND:
        return FailureCategory.IKE_OUTPUT_MALFORMED
    return None


def _nonzero_failure_category(output: ProcessOutput, *, binary_usable: bool) -> FailureCategory:
    """Classify a nonzero exit using only bounded, pinned-tool diagnostics."""
    # Stock ike-scan reports DNS and source-port failures as non-zero exits.
    # Match only its bounded diagnostics so a target/environment failure cannot
    # be reported as a broken local executable.
    if _is_target_resolution_failure(output):
        return FailureCategory.TARGET_CONNECT_FAILED
    if _is_source_port_bind_failure(output):
        # There is no separate public IKE bind category in the stable
        # vocabulary. Keep the existing exit-3 local-dependency surface,
        # while reserving local_ike_scan_broken for an unusable binary.
        return FailureCategory.LOCAL_IKE_SCAN_MISSING
    return (
        FailureCategory.LOCAL_IKE_SCAN_BROKEN
        if not binary_usable
        else FailureCategory.TARGET_SCAN_FAILED
    )


def _is_target_resolution_failure(output: ProcessOutput) -> bool:
    """Return whether ike-scan's diagnostic identifies a DNS target failure."""
    diagnostic = _decode(output.stdout + b"\n" + output.stderr).casefold()
    return "gethostbyname failed" in diagnostic or "no hosts to process" in diagnostic


def _is_source_port_bind_failure(output: ProcessOutput) -> bool:
    """Return whether pinned ike-scan diagnostics report a local source bind failure."""
    diagnostic = _decode(output.stdout + b"\n" + output.stderr).casefold()
    return (
        "could not bind network socket to local port" in diagnostic
        or "bind: address already in use" in diagnostic
        or "bind: permission denied" in diagnostic
        or "bind: operation not permitted" in diagnostic
    )


def _process_response(mode: IKEMode, *, output: ProcessOutput, text: str) -> ParsedIKEResponse:
    """Keep process failures distinct from parsed responder states."""
    if output.timed_out or output.output_limited or output.return_code != 0:
        return ParsedIKEResponse(mode=mode, status=IKEParseStatus.NO_RESPONSE)
    return parse_ike_scan_output(mode, text=text)


def _process_failure(output: ProcessOutput) -> CollectionFailure | None:
    """Map child-process failures onto the collector contract."""
    if output.timed_out:
        return CollectionFailure(kind=CollectionFailureKind.TIMEOUT, message="probe timeout")
    if output.output_limited:
        return CollectionFailure(
            kind=CollectionFailureKind.MALFORMED,
            message="tool output exceeded the configured byte limit",
        )
    if output.return_code != 0:
        if _is_target_resolution_failure(output):
            return CollectionFailure(
                kind=CollectionFailureKind.EXECUTION,
                message="target hostname could not be resolved by ike-scan",
            )
        return CollectionFailure(
            kind=CollectionFailureKind.EXECUTION,
            message="ike-scan exited nonzero",
        )
    return None
