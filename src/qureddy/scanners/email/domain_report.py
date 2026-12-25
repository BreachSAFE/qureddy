# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Publisher snapshot → redacted evidence and independent control findings.

DNS and policy sources never create a synthetic SMTP session or DKIM verdict.
"""

from __future__ import annotations

import hashlib
from typing import TYPE_CHECKING

from qureddy.core.models import Confidence, Evidence, Finding, ObservationType, Readiness, Severity
from qureddy.scanners.email.domain_policy import assess_domain

if TYPE_CHECKING:
    from collections.abc import Iterator

    from qureddy.core.email import EmailReceipt
    from qureddy.core.models import Asset


def domain_evidence(receipt: EmailReceipt, asset: Asset) -> Iterator[Evidence]:
    """Keep stable record identity without publishing a full customer DNS export."""
    for record in sorted(receipt.dns, key=lambda row: (row.name, row.rrtype)):
        yield Evidence(
            id=f"dns-{record.rrtype}-{record.name}",
            asset_id=asset.id,
            protocol="dns",
            evidence_type=f"dns.{record.rrtype.lower()}",
            observation_type=ObservationType.OBSERVED,
            source=record.source,
            dns=record.observation(),
            notes=(f"RRset SHA-256 {record.digest}",),
        )
    if receipt.sts_policy is not None:
        digest = hashlib.sha256(receipt.sts_policy.encode()).hexdigest()
        yield Evidence(
            id="sts-policy",
            asset_id=asset.id,
            protocol="email",
            evidence_type="email.mta_sts.policy",
            observation_type=ObservationType.OBSERVED,
            source="Saved MTA-STS policy",
            notes=(f"Policy SHA-256 {digest}",),
        )


def _severity(status: str) -> Severity:
    if status in {"unauthorized", "mismatch"}:
        return Severity.MEDIUM
    if status in {"missing", "invalid"}:
        return Severity.LOW
    return Severity.INFO


def domain_findings(
    receipt: EmailReceipt, asset: Asset, evidence: tuple[Evidence, ...]
) -> Iterator[Finding]:
    """Attribute each control to its saved capture, including negative answers."""
    if not receipt.dns:
        return
    checks = assess_domain(asset.display_name, receipt.dns, receipt.sts_policy)
    for kind, title, detail in checks:
        rule, _, status = kind.rpartition(".")
        yield Finding(
            id=kind,
            asset_id=asset.id,
            evidence_ids=tuple(
                row.id
                for row in evidence
                if row.dns is not None or (rule == "email.mta_sts" and row.id == "sts-policy")
            ),
            rule_id=rule,
            finding_type=kind,
            title=f"{title} · {status}",
            description=detail,
            severity=_severity(status),
            readiness=Readiness.UNKNOWN,
            confidence=Confidence.MEDIUM,
            protocol="email",
        )
