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
            parsed = parse_certificate(openssl_path, block, timeout_seconds=timeout_seconds)
            cert = parsed if parsed.serial else None
        except LocalOpenSSLMissing, ValueError:
            cert = None
        records.append((cert, block))
    return records


def _member(
    asset: Asset,
    cert: CertificateObservation | None,
    pem: str,
    runtime: str | None,
    source: str | None,
) -> Evidence:
    """An unreadable block occupies its wire slot without contributing raw bytes."""
    try:
        details = cert.public_details(pem) if cert else None
    except ValueError:
        details = None
    item = evidence_from_certificate(asset, details, runtime=runtime)
    return item.model_copy(update={"source": source}) if source else item


def _chain_position(evidence: list[Evidence], index: int) -> ChainPosition:
    """Display chains root-first while preserving each original wire slot."""
    last = evidence[-1].certificate
    root_seen = last and last.is_self_signed and last.is_ca
    return ChainPosition(
        wire_index=index,
        display_index=len(evidence) - index - 1,
        root_status="observed" if root_seen else "not_observed",
    )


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
    records = records or [(None, "")]
    evidence = [_member(asset, cert, pem, runtime, source) for cert, pem in records]
    findings: list[Finding] = []
    for index, (observed, _) in enumerate(records):
        cert = observed
        item = evidence[index]
        if item.certificate is None or cert is None:
            continue
        if len(records) > 1:
            chain = _chain_position(evidence, index)
            cert = cert.model_copy(update={"chain": chain})
            details = item.certificate.model_copy(update={"chain": chain})
            item = item.model_copy(update={"certificate": details})
            evidence[index] = item
        if include_findings:
            findings.extend(findings_from_certificate(asset, item, cert, now=now))
    return evidence, tuple(findings)
