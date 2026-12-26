# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""DNSSEC failures and direct CAA publications → findings bound to exact observations."""

from __future__ import annotations

from typing import TYPE_CHECKING, Literal

from dns.edns import EDECode

from qureddy.core.dns import PINNED_SOURCE, VALIDATOR_SOURCE
from qureddy.core.dnssec import DNSSEC_BOGUS_RULE
from qureddy.core.models import Confidence, Finding, Readiness, Severity

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator

    from qureddy.core.dns import DNSObservation
    from qureddy.core.models import Evidence

type _Origin = Literal["pinned", "reported", "resolver_ede", "reported_ede"]
_DNSSEC = "https://www.rfc-editor.org/rfc/rfc4033.html#section-5"
_EDE = "https://www.rfc-editor.org/rfc/rfc8914.html#section-4.7"


def _claim(record: DNSObservation, *, resolved: bool) -> tuple[_Origin, str] | None:
    """A saved label cannot attest to a local check. An explicit verdict takes precedence."""
    if record.dnssec == "bogus":
        return _verdict(record, resolved=resolved)
    if record.status != "error" or EDECode.DNSSEC_BOGUS not in record.ede_codes:
        return None
    if resolved and record.source == VALIDATOR_SOURCE:
        return "resolver_ede", "The configured resolver returned EDE 6 (DNSSEC Bogus)."
    return "reported_ede", "The DNS source reported EDE 6 (DNSSEC Bogus)."


def _verdict(record: DNSObservation, *, resolved: bool) -> tuple[_Origin, str]:
    """Only positive live answers can fail verification under the operator's pin."""
    if resolved and record.source == PINNED_SOURCE and record.status == "answer":
        return "pinned", "The direct answer failed the local pinned DNSKEY check."
    return "reported", "The DNS source reported a bogus result. No independent check was made."


def dns_findings(
    evidence: Iterable[Evidence], *, resolved: bool, recipient: str | None = None
) -> Iterator[Finding]:
    """Bind the stable question to the finding and this capture to its evidence link."""
    for item in evidence:
        record = item.dns
        if record is None:
            continue
        if claim := _claim(record, resolved=resolved):
            yield _finding(item, f"{record.rrtype} {record.name}", *claim)
        elif record.name == recipient and record.rrtype == "CAA" and record.usable_response:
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


def _finding(item: Evidence, question: str, kind: _Origin, detail: str) -> Finding:
    """An EDE describes a failed lookup without changing its DNSSEC verdict."""
    diagnostic = kind in {"resolver_ede", "reported_ede"}
    title = "Pinned DNSSEC check failed" if kind == "pinned" else "DNSSEC bogus reported"
    if diagnostic:
        detail += " This diagnostic leaves DNSSEC indeterminate."
    return Finding(
        id=f"{DNSSEC_BOGUS_RULE}-{item.id}",
        asset_id=item.asset_id,
        evidence_ids=(item.id,),
        rule_id=DNSSEC_BOGUS_RULE,
        finding_type=f"{DNSSEC_BOGUS_RULE}.{kind}",
        probe_identity=question,
        title=f"{title}{' (EDE 6)' if diagnostic else ''} · {question}",
        description=f"{question}. {detail} Local delegation validation was not performed.",
        severity=Severity.CRITICAL,
        readiness=Readiness.UNKNOWN,
        confidence=Confidence.HIGH if kind == "pinned" else Confidence.MEDIUM,
        protocol="dns",
        references=(_DNSSEC, _EDE) if diagnostic else (_DNSSEC,),
        remediation="Check the trust anchor, delegation and signatures before use.",
    )
