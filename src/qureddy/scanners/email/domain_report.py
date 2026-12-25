# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Publisher snapshot → redacted evidence and independent control findings.

DNS and policy sources never create a synthetic SMTP session or DKIM verdict.
Null MX → only the recipient domain's MX record establishes non-applicability.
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


def _applies(row: Evidence, rule: str, domain: str) -> bool:
    """Do not attach unrelated records or provider observations to policy findings."""
    record = row.dns
    if record is None:
        return rule == "email.mta_sts" and row.evidence_type == "email.mta_sts.policy"
    if record.rrtype == "MX":
        return rule in {"email.mta_sts", "email.dane", "email.dmarc"} and record.name == domain
    if record.rrtype == "TLSA":
        return rule == "email.dane"
    return _txt_applies(record.name, rule, domain)


def _txt_applies(name: str, rule: str, domain: str) -> bool:
    """Reporting authorization also depends on the external publisher's DMARC records."""
    if rule.startswith("email.dmarc."):
        return name.startswith("_dmarc.") or "._report._dmarc." in name
    if rule == "email.dmarc":
        owner = name.removeprefix("_dmarc.")
        return name == domain or (owner != name and f".{domain}".endswith(f".{owner}"))
    owners = {
        "email.spf": domain,
        "email.mta_sts": f"_mta-sts.{domain}",
        "email.tls_rpt": f"_smtp._tls.{domain}",
    }
    return owners.get(rule) == name


def _policy_refs(
    evidence: tuple[Evidence, ...], rule: str, domain: str, status: str
) -> tuple[str, ...]:
    """A Null MX determines route applicability independently of TLSA or STS data."""
    if status == "not_applicable":
        return tuple(
            row.id
            for row in evidence
            if row.dns and (row.dns.name, row.dns.rrtype) == (domain, "MX")
        )
    return tuple(row.id for row in evidence if _applies(row, rule, domain))


def domain_findings(
    receipt: EmailReceipt, asset: Asset, evidence: tuple[Evidence, ...]
) -> Iterator[Finding]:
    """Attribute each control to its saved capture, including negative answers."""
    if not receipt.dns:
        return
    checks = assess_domain(asset.display_name, receipt.dns, receipt.sts_policy)
    for kind, title, detail in checks:
        rule, _, status = kind.rpartition(".")
        refs = _policy_refs(evidence, rule, asset.display_name, status)
        if not refs:
            continue
        yield Finding(
            id=kind,
            asset_id=asset.id,
            evidence_ids=refs,
            rule_id=rule,
            finding_type=kind,
            title=f"{title} · {status.replace('_', ' ')}",
            description=detail,
            severity=_severity(status),
            readiness=Readiness.NOT_APPLICABLE if status == "not_applicable" else Readiness.UNKNOWN,
            confidence=Confidence.MEDIUM,
            protocol="email",
        )
