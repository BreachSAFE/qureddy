# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Publisher snapshot → redacted evidence and independent control findings.

DNS and policy sources never create a synthetic SMTP session or DKIM verdict.
Null MX → only the recipient domain's MX record establishes non-applicability.
"""

from __future__ import annotations

import hashlib
from typing import TYPE_CHECKING

from qureddy.core.email import bimi_owner
from qureddy.core.email_sts import STSObservation
from qureddy.core.models import Confidence, Evidence, Finding, ObservationType, Readiness, Severity
from qureddy.scanners.common.dns_evidence import dns_evidence
from qureddy.scanners.email.domain_policy import assess_domain

if TYPE_CHECKING:
    from collections.abc import Iterator

    from qureddy.core.email import EmailReceipt
    from qureddy.core.models import Asset
    from qureddy.scanners.email.bimi import LogoCheck


def domain_evidence(
    receipt: EmailReceipt,
    asset: Asset,
    logo: LogoCheck | None = None,
    sts: STSObservation | None = None,
) -> Iterator[Evidence]:
    """Keep stable record identity without publishing a full customer DNS export."""
    yield from dns_evidence(receipt.dns, asset)
    if logo and logo[2]:
        yield _logo_evidence(asset, logo[2])
    policy = sts if sts is not None else receipt.sts_policy
    if policy is not None:
        yield _sts_evidence(asset, policy)


def _sts_evidence(asset: Asset, policy: STSObservation | str) -> Evidence:
    """A saved digest has no HTTPS provenance, even when the body matches a live one."""
    if isinstance(policy, STSObservation):
        digest, sts = policy.sha256, policy
    else:
        digest, sts = hashlib.sha256(policy.encode()).hexdigest(), None
    return Evidence(
        id="sts-policy",
        asset_id=asset.id,
        protocol="email",
        evidence_type="email.mta_sts.policy",
        observation_type=ObservationType.OBSERVED,
        source="MTA-STS HTTPS" if sts else "Saved MTA-STS policy",
        email=sts,
        notes=(f"Policy SHA-256 {digest}",) if digest else (),
    )


def _logo_evidence(asset: Asset, digest: str) -> Evidence:
    return Evidence(
        id="bimi-logo",
        asset_id=asset.id,
        protocol="email",
        evidence_type="email.bimi.logo",
        observation_type=ObservationType.OBSERVED,
        source="BIMI HTTPS",
        notes=(f"Logo SHA-256 {digest}",),
    )


_REFERENCES = {
    "email.dane": (
        "https://www.rfc-editor.org/rfc/rfc7672.html#section-2.2.2",
        "https://www.rfc-editor.org/rfc/rfc7672.html#section-2.2.3",
    ),
    "email.mta_sts": (
        "https://www.rfc-editor.org/rfc/rfc8461.html#section-3.1",
        "https://www.rfc-editor.org/rfc/rfc8461.html#section-3.2",
        "https://www.rfc-editor.org/rfc/rfc8461.html#section-3.3",
        "https://www.rfc-editor.org/rfc/rfc8461.html#section-4.1",
    ),
    "email.bimi": (
        "https://datatracker.ietf.org/doc/html/draft-brand-indicators-for-message-identification-15#section-4.3",
    ),
    "email.bimi.logo": (
        "https://datatracker.ietf.org/doc/html/draft-svg-tiny-ps-abrotman-13#section-2",
    ),
    "email.dmarc": (
        "https://www.rfc-editor.org/rfc/rfc9989.html#section-4.7",
        "https://www.rfc-editor.org/rfc/rfc9989.html#section-4.10.1",
    ),
    "email.dmarc.rua": ("https://www.rfc-editor.org/rfc/rfc9990.html#section-4",),
    "email.dmarc.ruf": (
        "https://www.rfc-editor.org/rfc/rfc9991.html#section-5",
        "https://www.rfc-editor.org/rfc/rfc9990.html#section-4",
    ),
}


def _severity(rule: str, status: str) -> Severity:
    # DMARC monitoring or testing warrants review independently of report delivery.
    if (rule, status) == ("email.dmarc", "review"):
        return Severity.MEDIUM
    return {
        "unauthorized": Severity.MEDIUM,
        "mismatch": Severity.MEDIUM,
        "missing": Severity.LOW,
        "invalid": Severity.LOW,
    }.get(status, Severity.INFO)


def _applies(row: Evidence, rule: str, domain: str, owners: frozenset[str]) -> bool:
    """Do not attach unrelated records or provider observations to policy findings."""
    record = row.dns
    if record is None:
        documents = {"email.bimi.logo": "email.bimi.logo", "email.mta_sts": "email.mta_sts.policy"}
        return row.evidence_type == documents.get(rule)
    if record.rrtype == "MX":
        return rule in {"email.mta_sts", "email.dane", "email.dmarc"} and record.name == domain
    if record.rrtype == "TLSA":
        return rule == "email.dane" and record.name in owners
    if rule in {"email.dmarc.rua", "email.dmarc.ruf"}:
        return record.rrtype == "TXT" and record.name in owners
    return record.rrtype == "TXT" and _txt_applies(record.name, rule, domain)


def _txt_applies(name: str, rule: str, domain: str) -> bool:
    """Match single-owner controls and the primary DMARC policy tree."""
    if rule == "email.dmarc":
        owner = name.removeprefix("_dmarc.")
        return name == domain or (owner != name and f".{domain}".endswith(f".{owner}"))
    owners = {
        "email.bimi": bimi_owner(domain),
        "email.bimi.logo": bimi_owner(domain),
        "email.spf": domain,
        "email.mta_sts": f"_mta-sts.{domain}",
        "email.tls_rpt": f"_smtp._tls.{domain}",
    }
    return owners.get(rule) == name


def _dmarc_refs(rows: list[Evidence], owners: frozenset[str]) -> tuple[str, ...]:
    """Only the selected positive policy can earn credit. Keep existence and negative answers."""
    return tuple(
        row.id for row in rows if row.dns and (row.dns.name in owners or row.dns.status != "answer")
    )


def _null_mx_refs(evidence: tuple[Evidence, ...], domain: str) -> tuple[str, ...]:
    """Only the recipient's MX record can declare that no delivery route exists."""
    return tuple(
        row.id for row in evidence if row.dns and (row.dns.name, row.dns.rrtype) == (domain, "MX")
    )


def _policy_refs(
    evidence: tuple[Evidence, ...], rule: str, domain: str, status: str, owners: frozenset[str]
) -> tuple[str, ...]:
    """Bind policy findings to the owners selected during assessment."""
    if status == "not_applicable":
        return _null_mx_refs(evidence, domain)
    rows = [row for row in evidence if _applies(row, rule, domain, owners)]
    if rule == "email.dmarc" and owners:
        return _dmarc_refs(rows, owners)
    return tuple(row.id for row in rows)


def _failure_identity(kind: str, sts: STSObservation | None) -> str | None:
    """Separate retryable HTTPS outcomes without hashing policy IDs, dates or diagnostic text."""
    if kind == "email.mta_sts.fetch_failed" and sts:
        return f"mta-sts.https.{sts.result}"
    return None


def domain_findings(
    receipt: EmailReceipt,
    asset: Asset,
    evidence: tuple[Evidence, ...],
    logo: LogoCheck | None = None,
    sts: STSObservation | None = None,
) -> Iterator[Finding]:
    """Attribute each control to its saved capture, including negative answers."""
    if not receipt.dns:
        return
    owners, checks, request = assess_domain(
        asset.display_name, receipt.dns, sts or receipt.sts_policy
    )
    if logo:
        checks.append((f"email.bimi.logo.{logo[0]}", "BIMI SVG Tiny PS", logo[1]))
    for kind, title, detail in checks:
        rule, _, status = kind.rpartition(".")
        refs = _policy_refs(
            evidence, rule, asset.display_name, status, owners.get(rule, frozenset())
        )
        if not refs:
            continue
        yield Finding(
            id=kind,
            asset_id=asset.id,
            evidence_ids=refs,
            rule_id=rule,
            finding_type=kind,
            probe_identity=_failure_identity(kind, sts),
            dmarc_request=request if rule == "email.dmarc" else None,
            title=f"{title} · {status.replace('_', ' ')}",
            description=detail,
            severity=_severity(rule, status),
            references=_REFERENCES.get(rule, ()),
            readiness=Readiness.NOT_APPLICABLE if status == "not_applicable" else Readiness.UNKNOWN,
            confidence=Confidence.MEDIUM,
            protocol="email",
        )
