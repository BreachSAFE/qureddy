# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Parsed control findings → evidence-backed points for the publisher alone.

The scanner already evaluated the DNS content. Never parse report prose, assume
a TXT answer is a valid policy, or score raw DNS records unrelated to a rule.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.quscore_factors import ScoreCategory, ScoreFactor

if TYPE_CHECKING:
    from collections.abc import Sequence

    from qureddy.core.email_policy import DeliveryContext, MailRoute
    from qureddy.core.models import Evidence, Finding

# BreachSAFE weights, independent of the RFCs defining the underlying checks.
_CONTROLS = {
    "email.dmarc": ("DMARC", "TXT", "quarantine or reject requested", 150),
    "email.spf": ("SPF", "TXT", "hard-fail fallback", 100),
    "email.mta_sts": ("MTA-STS", "TXT", "enforce policy covers reported routes", 125),
    "email.tls_rpt": ("TLS-RPT", "TXT", "reporting destination published", 50),
    "email.dane": ("DANE", "TLSA", "secure SMTP associations reported", 125),
}


def _factor(source: str, label: str, points: int) -> ScoreFactor:
    return ScoreFactor(category=ScoreCategory.POLICY, factor=label, points=points, source=source)


def _usable(row: Evidence, rule: str, kind: str) -> bool:
    """A delivery or an unrelated TXT record cannot support a policy assessment."""
    record = row.dns
    if not record or record.rrtype != kind:
        return False
    if record.status == "error" or record.dnssec == "bogus":
        return False
    return rule != "email.dmarc" or record.name.startswith("_dmarc.")


def _anchor(finding: Finding, sources: dict[str, Evidence], kind: str) -> Evidence | None:
    """Attribute DMARC to a policy owner rather than the sender's SPF record."""
    candidates = []
    for ref in finding.evidence_ids:
        row = sources.get(ref)
        if not row or row.asset_id != finding.asset_id:
            return None
        if _usable(row, finding.rule_id, kind):
            candidates.append(row)
    return min(candidates, key=_preference, default=None)


def _preference(row: Evidence) -> tuple[bool, str]:
    """Prefer a positive RRset and use a stable reference to break ties."""
    return not (row.dns and row.dns.status == "answer"), row.id


def _contribution(finding: Finding, sources: dict[str, Evidence]) -> ScoreFactor | None:
    rule = finding.rule_id
    label, kind, success, weight = _CONTROLS[rule]
    state = finding.finding_type.removeprefix(rule + ".")
    row = _anchor(finding, sources, kind)
    if row is None or not row.dns:
        return None
    if state == "observed" and row.dns.status == "answer":
        return _factor(row.id, f"{label} · {success}", weight)
    if state in {"review", "missing", "invalid", "mismatch"}:
        return _factor(row.id, f"{label} · {state}, control not established", 0)
    if rule == "email.mta_sts" and state == "unassessed" and row.dns.status == "answer":
        # assess_mta_sts validates the indicator before returning unassessed on an answer.
        return _factor(row.id, "MTA-STS · indicator only, enforcement unassessed", 25)
    return None


def policy_factors(evidence: Sequence[Evidence], findings: Sequence[Finding]) -> list[ScoreFactor]:
    """Keep one contribution per control, independent of finding and RRset order."""
    sources = {row.id: row for row in evidence}
    controls: dict[str, ScoreFactor] = {}
    for finding in findings:
        if finding.rule_id not in _CONTROLS:
            continue
        if part := _contribution(finding, sources):
            if finding.rule_id in controls:
                raise ValueError("duplicate publisher policy control")
            controls[finding.rule_id] = part
    return [controls[key] for key in sorted(controls)]


def _sts_points(route: MailRoute) -> int:
    """A failed fetch or a mismatch cannot substantiate enforcement."""
    covered = route.sts_fetch == "validated" and route.sts_mx_match
    active = route.sts_mode == "enforce" and route.sts_max_age
    return 125 if covered and active else 25


def _route_factors(source: str, route: MailRoute) -> list[ScoreFactor]:
    factors = []
    if route.sts_id:
        factors.append(_factor(source, "Recorded MTA-STS route policy", _sts_points(route)))
    if route.tlsa in {"match", "mismatch"}:
        points = 125 if route.tlsa == "match" else 0
        factors.append(_factor(source, f"Recorded TLSA {route.tlsa}", points))
    return factors


def context_policy(row: Evidence, context: DeliveryContext) -> list[ScoreFactor]:
    """A saved policy or receiver statement does not prove message verification."""
    factors = _route_factors(row.id, context.route) if context.route else []
    if (policy := context.policy) and policy.dmarc:
        enforce = policy.dmarc in {"quarantine", "reject"} and policy.t != "y"
        factors.append(_factor(row.id, f"Reported DMARC · {policy.dmarc}", 150 if enforce else 0))
    return factors
