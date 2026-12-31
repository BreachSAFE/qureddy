# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Shared scan-result builders for the CBOM output tests.

Extracted from tests/test_cbom.py (issue #298) so the CycloneDX-contract and
CBOM-semantics test modules can each stay under the 400-line ceiling while
sharing one canonical fixture. Not a test module itself (no ``test_*``).
"""

from __future__ import annotations

import contextlib
import io
import json
import locale
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from qureddy.core.certificate import CertificateDetails, ChainPosition
from qureddy.core.models import (
    Asset,
    Evidence,
    Finding,
    ObservationType,
    OpenSSLDependency,
    ProbeCommand,
    ProbeResult,
    Readiness,
    ScanMetadata,
    ScanResult,
    ScanSummary,
    ScanTarget,
    Severity,
)
from qureddy.core.quscore import calculate_quscore
from qureddy.output.cbom import render_cbom


def _rsa_certificates(*, self_signed: bool | None = False) -> tuple[CertificateDetails, ...]:
    """Read the actual RSA certificate bytes so signer and identity checks run."""
    name = "self_signed.pem" if self_signed else "two_cert_chain.pem"
    data = (Path(__file__).parent / "fixtures" / "certs" / name).read_bytes()
    certs = x509.load_pem_x509_certificates(data)
    details: list[CertificateDetails] = []
    for index, cert in enumerate(certs):
        digest = cert.signature_hash_algorithm
        assert digest is not None
        chain = None
        if len(certs) > 1:
            chain = ChainPosition(
                wire_index=index,
                display_index=len(certs) - index - 1,
                root_status="not_observed",
            )
        details.append(
            CertificateDetails.model_validate(
                {
                    "pem": cert.public_bytes(Encoding.PEM).decode("ascii"),
                    "serial_number": f"{cert.serial_number:X}",
                    "not_valid_before": cert.not_valid_before_utc.isoformat(),
                    "not_valid_after": cert.not_valid_after_utc.isoformat(),
                    "signature_algorithm": f"{digest.name}WithRSAEncryption",
                    "public_key_algorithm": "rsaEncryption",
                    "public_key_bits": 2048,
                    "is_self_signed": self_signed,
                    "is_post_quantum_signature": False,
                    "chain": chain,
                }
            )
        )
    return tuple(details)


def _build_result(*observations: Evidence) -> ScanResult:
    """Build the score and its source references from the same observations."""
    target = ScanTarget(
        original_input="example.com",
        host="example.com",
        port=443,
        sni="example.com",
        locator="tls://example.com:443",
    )
    asset = Asset(
        id="asset-1",
        asset_type="tls.endpoint",
        locator=target.locator,
        display_name="example.com:443",
    )
    observations = observations or (
        Evidence(
            id="ev-1",
            asset_id=asset.id,
            evidence_type="tls.negotiation",
            observation_type=ObservationType.NEGOTIATED,
            source="qureddy.scanners.tls.parse",
            protocol_version="TLSv1.3",
            cipher_suite="TLS_AES_256_GCM_SHA384",
            negotiated_group="X25519MLKEM768",
        ),
    )
    finding = Finding(
        id="finding-1",
        asset_id=asset.id,
        evidence_ids=(observations[0].id,),
        rule_id="tls.hybrid.negotiated_pq",
        finding_type="tls.kex.hybrid",
        title="TLS 1.3 negotiated X25519MLKEM768",
        description="test",
        severity=Severity.INFO,
        readiness=Readiness.TRANSITIONAL_HYBRID,
        confidence="high",  # type: ignore[arg-type]
        protocol_version="TLSv1.3",
        negotiated_group="X25519MLKEM768",
    )
    dependency = OpenSSLDependency(
        path="/opt/homebrew/opt/openssl@3.5/bin/openssl",
        version="3.5.7",
        supports_tls13_groups=True,
        supports_x25519mlkem768=True,
    )
    findings = (finding,) if observations[0].negotiated_group == finding.negotiated_group else ()
    score = calculate_quscore(observations)
    return ScanResult(
        scan=ScanMetadata(
            scan_id="scan-test",
            started_at=datetime.now(UTC),
            completed_at=datetime.now(UTC),
            status="completed",
        ),
        target=target,
        dependencies=(dependency,),
        assets=(asset,),
        evidence=observations,
        findings=findings,
        summary=ScanSummary(
            target=target.locator,
            finding_count=len(findings),
            highest_severity=finding.severity if findings else None,
            readiness=finding.readiness if findings else Readiness.UNKNOWN,
            quscore=score,
            quscore_reason=score.limitation if score else None,
        ),
    )


def _render(result: ScanResult) -> dict[str, Any]:
    buf = io.StringIO()
    render_cbom(result, buf)
    payload: dict[str, Any] = json.loads(buf.getvalue())
    return payload


# The openssl subcommand a real probe records; only the interpreter/prefix path
# differs from one host to the next. It carries the target and forced group,
# which are semantic and must survive canonicalization verbatim (#207).
_PROBE_ARGS: tuple[str, ...] = (
    "s_client",
    "-connect",
    "example.com:443",
    "-groups",
    "X25519MLKEM768",
    "-servername",
    "example.com",
)


def _build_result_with_probe(executable: str) -> ScanResult:
    """A scan whose sole evidence carries a ProbeResult run from ``executable``.

    Two hosts observing identical crypto differ only in where their openssl binary
    lives (e.g. /opt/homebrew/opt/openssl@3.5/bin/openssl vs /usr/bin/openssl). This
    lets a test vary that host-specific path while holding the observed crypto and
    the probe's semantic arguments fixed (#207).
    """
    result = _build_result()
    probe_evidence = Evidence(
        id="ev-1",
        asset_id=result.assets[0].id,
        evidence_type="tls.negotiation",
        observation_type=ObservationType.NEGOTIATED,
        source="qureddy.scanners.tls.parse",
        protocol_version="TLSv1.3",
        cipher_suite="TLS_AES_256_GCM_SHA384",
        negotiated_group="X25519MLKEM768",
        probe_result=ProbeResult(
            command=ProbeCommand(
                executable=executable,
                args=_PROBE_ARGS,
                timeout_seconds=30,
            ),
            return_code=0,
            stdout_sha256="a" * 64,
            stderr_sha256="b" * 64,
            duration_ms=42,
            attempt_number=1,
        ),
    )
    return result.model_copy(update={"evidence": (probe_evidence,)})


def _render_reproducible_bytes(result: ScanResult) -> str:
    buf = io.StringIO()
    render_cbom(result, buf, reproducible=True)
    return buf.getvalue()


def _emit_reproducible_cbom_bytes() -> str:
    """Render a fixed, probe-bearing scan in reproducible mode.

    Called both in-process and from a child interpreter (a distinct
    ``PYTHONHASHSEED``) so a test can prove the serialized bytes do not depend on
    set/dict iteration order across processes (#196).
    """
    result = _build_result_with_probe("/opt/homebrew/opt/openssl@3.5/bin/openssl")
    return _render_reproducible_bytes(result)


@contextlib.contextmanager
def _forced_non_english_lc_time() -> Iterator[None]:
    """Force a non-English LC_TIME if one is installed; restore it on exit (#116).

    Never skips: where no non-English locale is available on the runner, the
    body still asserts correct parsing under the default locale.
    """
    original = locale.setlocale(locale.LC_TIME)
    try:
        for candidate in ("de_DE.UTF-8", "de_DE.utf8", "fr_FR.UTF-8", "German_Germany.1252"):
            with contextlib.suppress(locale.Error):
                locale.setlocale(locale.LC_TIME, candidate)
                break
        yield
    finally:
        locale.setlocale(locale.LC_TIME, original)
