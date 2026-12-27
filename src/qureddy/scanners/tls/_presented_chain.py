# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Pair each certificate in one server response with its own evidence and findings."""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.certificate import ChainPosition
from qureddy.core.errors import LocalOpenSSLMissing
from qureddy.scanners.tls._cert_findings import evidence_from_certificate, findings_from_certificate
from qureddy.scanners.tls.cert_probe import certificate_blocks, parse_certificate

if TYPE_CHECKING:
    from datetime import datetime

    from qureddy.core.certificate import CertificateObservation
    from qureddy.core.models import Asset, Evidence, Finding


def parse_presented_certificates(
    openssl_path: str, pem: str, timeout_seconds: int
) -> list[tuple[CertificateObservation | None, str]]:
    """Keep every wire slot when a single member cannot be read."""
    records = []
    for block in certificate_blocks(pem):
        try:
            cert = parse_certificate(openssl_path, block, timeout_seconds=timeout_seconds)
        except LocalOpenSSLMissing, ValueError:
            cert = None
        records.append((cert if cert and cert.serial else None, block))
    return records


def _observed_root(cert: CertificateObservation | None) -> bool:
    """A matching DN by itself cannot establish a self-signed CA."""
    return bool(cert and cert.is_self_signed and cert.is_ca)


def presented_chain(
    asset: Asset,
    records: list[tuple[CertificateObservation | None, str]],
    *,
    runtime: str | None,
    now: datetime | None,
    source: str | None = None,
    include_findings: bool = True,
) -> tuple[list[Evidence], tuple[Finding, ...]]:
    """Preserve the wire order and count one fetch even when parsing several PEMs."""
    if not records:
        missing = evidence_from_certificate(asset, None, pem="", runtime=runtime)
        if source is not None:
            missing = missing.model_copy(update={"source": source})
        return [missing], ()
    root_seen = _observed_root(records[-1][0])
    evidence: list[Evidence] = []
    findings: list[Finding] = []
    for index, (parsed, pem) in enumerate(records):
        cert = parsed
        if cert is not None and len(records) > 1:
            chain = ChainPosition(
                wire_index=index,
                display_index=len(records) - index - 1,
                root_status="observed" if root_seen else "not_observed",
            )
            cert = cert.model_copy(update={"chain": chain})
        try:
            item = evidence_from_certificate(asset, cert, pem=pem, runtime=runtime)
        except ValueError:
            cert = None
            item = evidence_from_certificate(asset, None, pem="", runtime=runtime)
        if source:
            item = item.model_copy(update={"source": source})
        evidence.append(item)
        if include_findings:
            findings.extend(findings_from_certificate(asset, item, cert, now=now))
    return evidence, tuple(findings)
