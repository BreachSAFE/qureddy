# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Group DNSSEC weaknesses by signer and method while retaining every source question."""

from __future__ import annotations

from collections import defaultdict
from typing import TYPE_CHECKING, NamedTuple

from qureddy.core.dns_assets import signing_method
from qureddy.core.models import Confidence, Finding, Readiness, Severity
from qureddy.core.rules import rule_text

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator

    from qureddy.core.dns import DNSObservation
    from qureddy.core.models import Evidence

# IANA DNS Security Algorithm Numbers, Use for DNSSEC Signing = MUST NOT.
# Only an RRSIG evidences the signing method. Published standby keys stay inventory.
_SIGNATURE_RULES = {
    1: "dns.dnssec.weak_signature_hash",
    3: "dns.dnssec.obsolete_signature",
    5: "dns.dnssec.weak_signature_hash",
    6: "dns.dnssec.obsolete_signature",
    7: "dns.dnssec.weak_signature_hash",
    12: "dns.dnssec.obsolete_signature",
}


class _Method(NamedTuple):
    rule: str
    owner: str
    algorithm: str


def _weak_methods(row: DNSObservation) -> Iterator[tuple[_Method, str]]:
    """Exclude unsuccessful lookups and unrelated hashes such as NSEC3 owner hashes."""
    if not row.usable_response:
        return
    for sig in row.details:
        if rule := _SIGNATURE_RULES.get(sig.algorithm):
            method = signing_method(sig.algorithm)
            yield _Method(rule, sig.signer or row.name, method), sig.type_covered
    if any(ds.digest_type == 1 for ds in row.delegations):
        yield _Method("dns.dnssec.weak_ds_digest", row.name, "SHA-1"), row.rrtype


def dns_crypto_findings(evidence: Iterable[Evidence]) -> Iterator[Finding]:
    """One advisory per asset, signer and method, even during dual signing."""
    groups: dict[tuple[str, _Method], dict[str, set[str]]] = defaultdict(dict)
    for item in evidence:
        if item.dns:
            for method, covered in _weak_methods(item.dns):
                groups[item.asset_id, method].setdefault(item.id, set()).add(covered)
    for (asset, method), sources in sorted(groups.items()):
        rule, owner, algorithm = method
        covered = ", ".join(sorted(set().union(*sources.values())))
        yield Finding(
            id=f"{asset}-{rule}-{owner}-{algorithm}",
            asset_id=asset,
            evidence_ids=tuple(sources),
            rule_id=rule,
            finding_type=rule,
            probe_identity=f"{owner} {algorithm}",
            title=f"{rule_text(rule, 'title')} · {owner} · {algorithm}",
            description=rule_text(
                rule, "description", owner=owner, method=algorithm, covered=covered
            ),
            remediation=rule_text(rule, "remediation"),
            severity=Severity.MEDIUM,
            readiness=Readiness.CLASSICALLY_WEAK,
            confidence=Confidence.HIGH,
            protocol="dns",
            algorithm=algorithm,
        )
