# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Input path → certificate file selection → canonical X.509 observations."""

from __future__ import annotations

import os
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from qureddy.core.errors import CertificateParseError
from qureddy.core.ids import asset_id, canonicalize_scan_result, new_id, scan_id
from qureddy.core.models import (
    Asset,
    Evidence,
    Finding,
    OpenSSLDependency,
    ScanResult,
)
from qureddy.core.target_models import CertificateTarget
from qureddy.core.vocabulary import ObservationType
from qureddy.scanners.common.metadata import build_scan_metadata
from qureddy.scanners.common.posture import build_scan_summary
from qureddy.scanners.tls._cert_findings import evidence_from_certificate, findings_from_certificate
from qureddy.scanners.tls.cert_probe import certificate_blocks, parse_certificate
from qureddy.scanners.tls.openssl_probe._constants import ENV_OVERRIDE
from qureddy.scanners.tls.openssl_probe.capability import probe_version, raise_if_unusable
from qureddy.scanners.tls.openssl_probe.resolver import require_configured_openssl

if TYPE_CHECKING:
    from qureddy.core.certificate import CertificateObservation

_CERTIFICATE_SUFFIXES = frozenset({".pem", ".crt", ".cer", ".der", ".cert"})
_MAX_FILE_BYTES = 10 * 1024 * 1024
PINNED_OPENSSL_PATH = "/opt/openssl/bin/openssl"


def _resolve_openssl(explicit: str | None) -> str:
    """Select one X.509 runtime. An invalid override must stop the scan."""
    if explicit is not None:
        require_configured_openssl(explicit, source="--openssl")
        return explicit
    path = os.environ.get(ENV_OVERRIDE, PINNED_OPENSSL_PATH)
    require_configured_openssl(path)
    return path


def _openssl_version(openssl_path: str, timeout_seconds: int) -> str:
    """Validate the runtime before parsing and preserve its full banner for provenance."""
    banner, dependency = probe_version(openssl_path, timeout_seconds=timeout_seconds)
    raise_if_unusable(dependency)
    return banner


def _certificate_pem(data: bytes) -> str:
    """Decode precisely one DER certificate or a text-only certificate inventory."""
    if b"-----BEGIN CERTIFICATE-----" in data:
        try:
            pem = data.decode("ascii")
        except UnicodeDecodeError as exc:
            raise CertificateParseError("certificate PEM is not ASCII text") from exc
        if "-----END CERTIFICATE-----" not in pem:
            raise CertificateParseError("certificate PEM is missing its end marker")
        return pem
    try:
        return x509.load_der_x509_certificate(data).public_bytes(Encoding.PEM).decode("ascii")
    except ValueError, OverflowError, x509.InvalidVersion:
        raise CertificateParseError("invalid DER certificate") from None


def _target(path: Path) -> CertificateTarget:
    rendered = str(path.resolve())
    return CertificateTarget(
        original_input=rendered,
        host=rendered,
        scheme="cert",
        locator=f"cert://{rendered}",
    )


def certificate_files(path: Path) -> tuple[Path, ...]:
    """Share the scanner's exact input set with CLI output alias checks."""
    if path.is_file():
        return (path,)
    if not path.is_dir():
        raise CertificateParseError(f"certificate path is not a file or directory: {path}")
    return tuple(
        sorted(
            item
            for item in path.rglob("*")
            if item.is_file() and (item.suffix.lower() in _CERTIFICATE_SUFFIXES or not item.suffix)
        )
    )


def _invalid_evidence(asset: Asset, path: Path, error: str) -> Evidence:
    return Evidence(
        id=new_id("ev"),
        asset_id=asset.id,
        evidence_type="cert.file",
        observation_type=ObservationType.NOT_TESTABLE,
        source="qureddy.scanners.cert",
        protocol="cert",
        notes=(f"path: {path}", f"certificate not parsed: {error}"),
    )


def _read_certificate_blocks(
    certificate_path: Path,
) -> tuple[tuple[str, ...], str | None]:
    """Read one file and return only its PEM certificate blocks."""
    try:
        data = certificate_path.read_bytes()
        if len(data) > _MAX_FILE_BYTES:
            raise CertificateParseError("certificate file exceeds the 10 MiB limit")
        text = _certificate_pem(data)
        pems = tuple(certificate_blocks(text))
        if "".join(text.split()) != "".join("".join(pems).split()):
            raise CertificateParseError("expected only public certificate blocks")
    except (CertificateParseError, OSError, ValueError) as exc:
        return (), str(exc)
    return pems, None


def _parse_certificate_block(
    certificate_path: Path,
    pem: str,
    block_index: int,
    openssl_path: str,
    timeout_seconds: int,
) -> CertificateObservation:
    """Parse one PEM block and retain its source path."""
    certificate = parse_certificate(openssl_path, pem, timeout_seconds=timeout_seconds).model_copy(
        update={"source_path": str(certificate_path.resolve()), "source_block": block_index}
    )
    if not certificate.issuer or not certificate.serial:
        raise CertificateParseError("OpenSSL returned incomplete certificate fields")
    return certificate


def _certificate_evidence(asset: Asset, certificate: CertificateObservation, pem: str) -> Evidence:
    """Preserve the original block and source alongside the typed certificate facts."""
    kind = "directory" if asset.asset_type == "x509.certificate.directory" else "file"
    certificate = certificate.model_copy(update={"input_kind": kind})
    details = certificate.public_details(pem)
    # RFC 5280 §§4.1.2.6 and 4.2.1.6 allow an empty subject only for a
    # non-issuing certificate with its identity in a critical SAN.
    if not details.subject and (
        not details.san_identity
        or details.is_ca
        or {"keyCertSign", "cRLSign"}.intersection(details.key_usage or ())
    ):
        raise CertificateParseError(
            "empty subject requires a non-issuing certificate with a critical SAN"
        )
    return evidence_from_certificate(asset, details, runtime="openssl/offline").model_copy(
        update={
            "protocol": "cert",
            "notes": (
                "offline certificate file",
                f"path: {certificate.source_path}",
                f"certificate role: {certificate.certificate_role or 'unknown'}",
                f"signature algorithm: {certificate.signature_algorithm}",
            ),
        }
    )


def _parse_certificate_blocks(
    certificate_path: Path,
    pems: tuple[str, ...],
    asset: Asset,
    openssl_path: str,
    timeout_seconds: int,
    *,
    assessed_at: datetime,
) -> tuple[list[Evidence], list[Finding]]:
    """Parse every PEM block and keep later valid blocks after a malformed block."""
    evidence: list[Evidence] = []
    findings: list[Finding] = []
    for block_index, pem in enumerate(pems):
        try:
            certificate = _parse_certificate_block(
                certificate_path, pem, block_index, openssl_path, timeout_seconds
            )
            record = _certificate_evidence(asset, certificate, pem)
        except (CertificateParseError, OSError, ValueError) as exc:
            evidence.append(
                _invalid_evidence(
                    asset,
                    certificate_path,
                    f"certificate block {block_index}: {exc}",
                )
            )
            continue
        evidence.append(record)
        findings.extend(
            item.model_copy(update={"protocol": "cert"})
            for item in findings_from_certificate(asset, record, certificate, now=assessed_at)
        )
    return evidence, findings


def _collect_files(
    files: tuple[Path, ...],
    asset: Asset,
    openssl_path: str,
    timeout_seconds: int,
    *,
    assessed_at: datetime,
) -> tuple[list[Evidence], list[Finding]]:
    """Parse each file and retain invalid-file evidence without network claims."""
    evidence: list[Evidence] = []
    findings: list[Finding] = []
    for certificate_path in files:
        pems, error = _read_certificate_blocks(certificate_path)
        if error is not None:
            evidence.append(_invalid_evidence(asset, certificate_path, error))
            continue
        block_evidence, block_findings = _parse_certificate_blocks(
            certificate_path, pems, asset, openssl_path, timeout_seconds, assessed_at=assessed_at
        )
        evidence.extend(block_evidence)
        findings.extend(block_findings)
    return evidence, findings


def _source_asset(target: CertificateTarget) -> Asset:
    """Share one stable asset across all blocks of a file or directory."""
    return Asset(
        id=asset_id(target, protocol="cert"),
        asset_type="x509.certificate.directory"
        if Path(target.original_input).is_dir()
        else "x509.certificate.file",
        locator=target.locator,
        display_name=target.original_input,
        protocol="cert",
    )


def scan_certificates(
    path: str | Path,
    *,
    openssl_path: str | None = None,
    timeout_seconds: int = 30,
) -> ScanResult:
    """Scan one certificate file or a directory of certificate files offline."""
    source = Path(path)
    target = _target(source)
    started = datetime.now(UTC)
    openssl = _resolve_openssl(openssl_path)
    version = _openssl_version(openssl, timeout_seconds)
    files = certificate_files(source)
    asset = _source_asset(target)
    evidence, findings = _collect_files(files, asset, openssl, timeout_seconds, assessed_at=started)
    if not any(item.certificate is not None for item in evidence):
        raise CertificateParseError(f"no readable X.509 certificate found under {path}")
    dependency = OpenSSLDependency(path=openssl, version=version)
    summary = build_scan_summary(
        target, findings, evidence, None, protocol="cert", assessed_at=started
    )
    return canonicalize_scan_result(
        ScanResult(
            scan=build_scan_metadata(
                scan_id=scan_id(target, scanner_name="cert"),
                started_at=started,
                scanner_name="cert",
                status="completed",
                total_attempts=len(files) or 1,
            ),
            target=target,
            dependencies=(dependency,),
            assets=(asset,),
            evidence=tuple(evidence),
            findings=tuple(findings),
            summary=summary,
        )
    )


class CertificateScanner:
    """Scanner contract adapter for offline certificate sources."""

    scanner_name = "cert"

    def __init__(self, *, openssl_path: str | None = None) -> None:
        """Create a scanner with an optional x509-capable OpenSSL override."""
        self._openssl_path = openssl_path

    def scan(self, target: CertificateTarget, *, timeout_seconds: int = 30) -> ScanResult:
        """Scan the path carried by a canonical ``cert`` target."""
        return scan_certificates(
            target.original_input,
            openssl_path=self._openssl_path,
            timeout_seconds=timeout_seconds,
        )
