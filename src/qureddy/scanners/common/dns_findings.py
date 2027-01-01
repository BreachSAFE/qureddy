# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""DNSSEC failures and direct CAA publications → findings bound to exact observations."""

from __future__ import annotations

from typing import TYPE_CHECKING, Literal

from dns.edns import EDECode

from qureddy.core.dns import PINNED_SOURCE, VALIDATOR_SOURCE
from qureddy.core.dns_inventory import INVENTORY_QUESTIONS
from qureddy.core.dns_publication import SPF_CATCH_ALL_RULE
from qureddy.core.dns_score import DNS_POLICY
from qureddy.core.dnssec import DNSSEC_BOGUS_RULE
from qureddy.core.models import Confidence, Finding, Readiness, Severity
from qureddy.core.rules import rule_text
from qureddy.scanners.common.dns_crypto_findings import dns_crypto_findings

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator

    from qureddy.core.dns import DNSObservation
    from qureddy.core.dns_score import DNSScore
    from qureddy.core.models import Evidence

type _Origin = Literal["pinned", "reported", "resolver_ede", "reported_ede"]
_DNSSEC = "https://www.rfc-editor.org/rfc/rfc4033.html#section-5"
_EDE = "https://www.rfc-editor.org/rfc/rfc8914.html"
_EDE_REGISTRY = "https://www.iana.org/assignments/dns-parameters#extended-dns-error-codes"
# RFC 8914 §§4.7-4.13 and IANA code 25 describe concrete validation failures.
# Unsupported algorithms, excessive iterations and indeterminate status do not.
_FAILURES = (
    (EDECode.DNSSEC_BOGUS, "DNSSEC Bogus"),
    (EDECode.SIGNATURE_EXPIRED, "Signature Expired"),
    (EDECode.SIGNATURE_NOT_YET_VALID, "Signature Not Yet Valid"),
    (EDECode.DNSKEY_MISSING, "DNSKEY Missing"),
    (EDECode.RRSIGS_MISSING, "RRSIGs Missing"),
    (EDECode.NO_ZONE_KEY_BIT_SET, "No Zone Key Bit Set"),
    (EDECode.NSEC_MISSING, "NSEC Missing"),
    (EDECode.SIGNATURE_EXPIRED_BEFORE_VALID, "Signature Expired before Valid"),
)


def _claim(record: DNSObservation, *, resolved: bool) -> tuple[_Origin, str, str] | None:
    """One alert per failed question. Resolver text stays private, including on import."""
    if record.dnssec == "bogus":
        return _verdict(record, resolved=resolved)
    if record.status != "error":
        return None
    diagnostic = _validation_diagnostic(record.ede_codes)
    if diagnostic is None:
        return None
    title, details = diagnostic
    if resolved and record.source == VALIDATOR_SOURCE:
        return "resolver_ede", title, f"The configured resolver returned {details}."
    return "reported_ede", title, f"The DNS source reported {details}."


def _validation_diagnostic(ede_codes: tuple[int, ...]) -> tuple[str, str] | None:
    """Render recognized errors in registry order without resolver-provided free text."""
    codes = []
    details = []
    for code, reason in _FAILURES:
        if code in ede_codes:
            identifier = f"EDE {int(code)}"
            codes.append(identifier)
            details.append(f"{identifier} ({reason})")
    if not codes:
        return None
    label = "DNSSEC bogus" if EDECode.DNSSEC_BOGUS in ede_codes else "DNSSEC validation failure"
    return f"{label} reported ({', '.join(codes)})", ", ".join(details)


def _verdict(record: DNSObservation, *, resolved: bool) -> tuple[_Origin, str, str]:
    """Only positive live answers can fail verification under the operator's pin."""
    if resolved and record.source == PINNED_SOURCE and record.status == "answer":
        detail = "The direct answer failed the local pinned DNSKEY check."
        return "pinned", "Pinned DNSSEC check failed", detail
    detail = "The DNS source reported a bogus result. No independent check was made."
    return "reported", "DNSSEC bogus reported", detail


def _delegation_sources(
    score: DNSScore, evidence: tuple[Evidence, ...], name: str
) -> tuple[str, ...]:
    """Link an insecure MX to the delegation records for the same owner."""
    if score.outcome != "insecure_mx" or score.delegation != "parent_missing":
        return ()
    return tuple(
        e.id
        for e in evidence
        if e.dns and e.dns.name == name and e.dns.rrtype in INVENTORY_QUESTIONS
    )


def policy_findings(score: DNSScore, evidence: Iterable[Evidence]) -> Iterator[Finding]:
    """Report the measured cause once, linked to the same record as the score."""
    evidence = tuple(evidence)
    category = {"insecure_mx": "dane", "dnssec_gap": "dnssec", "dane_gap": "dane"}.get(
        score.outcome
    )
    if category is None:
        return
    factor = next(f for f in score.factors if f.category == category)
    item = next(e for e in evidence if e.id == factor.source)
    row = item.dns
    if row is None or factor.points != 0 or not score.remediation:
        raise ValueError("DNS policy finding requires a measured gap and its source record")
    supporting = _delegation_sources(score, evidence, row.name)
    yield Finding(
        id=f"{DNS_POLICY}-{item.id}",
        asset_id=item.asset_id,
        evidence_ids=(item.id, *supporting),
        rule_id=DNS_POLICY,
        finding_type=f"{DNS_POLICY}.{score.outcome}",
        probe_identity=f"{row.rrtype} {row.name}",
        title=f"{score.headline} · {row.name}",
        description=score.detail,
        remediation=score.remediation,
        severity=Severity.INFO if score.outcome == "dane_gap" else Severity.LOW,
        readiness=Readiness.NOT_APPLICABLE,
        confidence=Confidence.HIGH,
        protocol="dns",
    )


def _broad_spf(item: Evidence, name: str) -> Finding:
    """Link the published pass mechanism to its TXT observation without exporting RDATA."""
    return Finding(
        id=f"{SPF_CATCH_ALL_RULE}-{item.id}",
        asset_id=item.asset_id,
        evidence_ids=(item.id,),
        rule_id=SPF_CATCH_ALL_RULE,
        finding_type=SPF_CATCH_ALL_RULE,
        probe_identity=f"TXT {name}",
        title=f"{rule_text(SPF_CATCH_ALL_RULE, 'title')} · {name}",
        description=rule_text(SPF_CATCH_ALL_RULE, "description"),
        remediation=rule_text(SPF_CATCH_ALL_RULE, "remediation"),
        severity=Severity.MEDIUM,
        readiness=Readiness.NOT_APPLICABLE,
        confidence=Confidence.HIGH,
        protocol="dns",
    )


def dns_findings(
    evidence: Iterable[Evidence], *, resolved: bool, recipient: str | None = None
) -> Iterator[Finding]:
    """Bind the stable question to the finding and this capture to its evidence link."""
    evidence = tuple(evidence)
    yield from dns_crypto_findings(evidence)
    for item in evidence:
        record = item.dns
        if record is None:
            continue
        if claim := _claim(record, resolved=resolved):
            yield _finding(item, f"{record.rrtype} {record.name}", *claim)
        elif record.name == recipient:
            yield from _recipient_findings(item, record)


def _recipient_findings(item: Evidence, record: DNSObservation) -> Iterator[Finding]:
    """Keep direct recipient publications separate from related DNS questions."""
    publication = record.publication
    if publication and (publication.control, publication.state) == ("spf", "broad_pass"):
        yield _broad_spf(item, record.name)
    elif record.rrtype == "CAA" and record.usable_response:
        yield from _caa_findings(item, record)


def _caa_findings(item: Evidence, record: DNSObservation) -> Iterator[Finding]:
    """Only NODATA establishes a missing RRset at an existing name (RFC 8659 §3)."""
    if record.status == "nodata":
        yield _caa_finding(
            item,
            record.name,
            "nodata",
            "No direct CAA record",
            "An ancestor may publish the applicable policy. Ancestors were not checked.",
        )
    if record.caa and record.caa.malformed:
        yield _caa_finding(
            item,
            record.name,
            "malformed",
            "Malformed CAA publication",
            "An invalid issue value authorizes no issuer. Check all records in the RRset.",
        )
    if record.caa and record.caa.unknown_critical:
        yield _caa_finding(
            item,
            record.name,
            "unknown_critical",
            "Unrecognized critical CAA property",
            "The scanner cannot interpret this property. Check issuer support before issuance.",
        )


def _caa_finding(item: Evidence, name: str, state: str, title: str, detail: str) -> Finding:
    """Report a publication observation without claiming the effective issuance policy."""
    rule = f"dns.caa.{state}"
    return Finding(
        id=f"{rule}-{item.id}",
        asset_id=item.asset_id,
        evidence_ids=(item.id,),
        rule_id=rule,
        finding_type=rule,
        probe_identity=f"CAA {name}",
        title=f"{title} · {name}",
        description=f"CAA {name}. {detail}",
        severity=Severity.LOW if state == "malformed" else Severity.INFO,
        readiness=Readiness.NOT_APPLICABLE,
        confidence=Confidence.MEDIUM,
        protocol="dns",
        references=(
            "https://www.rfc-editor.org/rfc/rfc8659.html#section-3",
            "https://www.rfc-editor.org/rfc/rfc8659.html#section-4",
        ),
        remediation="Review the applicable CAA RRset and authorized issuers.",
    )


def _finding(item: Evidence, question: str, kind: _Origin, title: str, detail: str) -> Finding:
    """An EDE describes a failed lookup without changing its DNSSEC verdict."""
    diagnostic = kind in {"resolver_ede", "reported_ede"}
    if diagnostic:
        detail += " This diagnostic leaves DNSSEC indeterminate."
    return Finding(
        id=f"{DNSSEC_BOGUS_RULE}-{item.id}",
        asset_id=item.asset_id,
        evidence_ids=(item.id,),
        rule_id=DNSSEC_BOGUS_RULE,
        finding_type=f"{DNSSEC_BOGUS_RULE}.{kind}",
        probe_identity=question,
        title=f"{title} · {question}",
        description=f"{question}. {detail} Local delegation validation was not performed.",
        severity=Severity.CRITICAL,
        readiness=Readiness.UNKNOWN,
        confidence=Confidence.HIGH if kind == "pinned" else Confidence.MEDIUM,
        protocol="dns",
        references=(_DNSSEC, f"{_EDE}#section-4", f"{_EDE}#section-6", _EDE_REGISTRY)
        if diagnostic
        else (_DNSSEC,),
        remediation="Check the trust anchor, delegation and signatures before use.",
    )
