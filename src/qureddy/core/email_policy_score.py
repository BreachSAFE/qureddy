# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Parsed control findings → evidence-backed points for the publisher alone.

The scanner already evaluated the DNS content. Never parse report prose, assume
a TXT answer is a valid policy, or score raw DNS records unrelated to a rule.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Literal

from qureddy.core.dns_budget import MAX_POINTS
from qureddy.core.email_dmarc import receipt_request
from qureddy.core.quscore import RATING_A_PLUS_MIN, QuRating, rating_from_score
from qureddy.core.quscore_factors import ScoreCategory, ScoreFactor

if TYPE_CHECKING:
    from collections.abc import Sequence

    from qureddy.core.dns import DNSObservation
    from qureddy.core.email_policy import DeliveryContext, Disposition, MailRoute
    from qureddy.core.models import Evidence, Finding

# BreachSAFE weights, independent of the RFCs defining the underlying checks.
_CONTROLS = {
    "email.dmarc": ("DMARC", "TXT", "quarantine or reject requested", MAX_POINTS["dmarc"]),
    "email.spf": ("SPF", "TXT", "hard-fail fallback", MAX_POINTS["spf"]),
    "email.mta_sts": (
        "MTA-STS",
        "TXT",
        "indicator only, enforcement unassessed",
        MAX_POINTS["mta_sts"],
    ),
    "email.tls_rpt": ("TLS-RPT", "TXT", "reporting destination published", MAX_POINTS["tls_rpt"]),
    "email.dane": ("DANE", "TLSA", "secure SMTP associations reported", MAX_POINTS["dane"]),
}


_ZERO_RESULTS = {"review", "missing", "invalid", "mismatch"}
_STS_PUBLICATION = {"indicator", "mx_unknown", "unverified"}
_STS_INACTIVE = {"testing", "none", "zero_lifetime"}


def _control_state(finding: Finding) -> str:
    """Use the same typed finding suffix for both coverage and points."""
    return finding.finding_type.removeprefix(finding.rule_id + ".")


def _policy_zero(rule: str, state: str) -> bool:
    return state in _ZERO_RESULTS or (rule == "email.mta_sts" and state in _STS_INACTIVE)


def policy_coverage(findings: Sequence[Finding]) -> str:
    """Count conclusive controls, including measured gaps, independently of points earned."""
    states = {item.rule_id: _control_state(item) for item in findings if item.rule_id in _CONTROLS}
    applicable = len(_CONTROLS) - sum(state == "not_applicable" for state in states.values())
    assessed = sum(
        state == "observed" or _policy_zero(rule, state) for rule, state in states.items()
    )
    return f"DNS policy · {assessed} of {applicable} controls assessed"


type PolicyGap = Literal["email.spf.unassessed", "email.spf.delegated"]


def pending_policy(findings: Sequence[Finding]) -> tuple[PolicyGap, ...]:
    """Only explicit unresolved checks qualify. Omitted controls carry no implied result."""
    gaps: set[PolicyGap] = set()
    for finding in findings:
        if finding.rule_id != "email.spf":
            continue
        if finding.finding_type == "email.spf.unassessed":
            gaps.add("email.spf.unassessed")
        elif finding.finding_type == "email.spf.delegated":
            gaps.add("email.spf.delegated")
    return tuple(sorted(gaps))


def policy_rating(score: int, gaps: tuple[PolicyGap, ...]) -> QuRating | None:
    """Withhold a letter only if the missing evidence could change its band."""
    if not gaps:
        return rating_from_score(score)
    rules = {gap.rpartition(".")[0] for gap in gaps}
    pending = sum(_CONTROLS[rule][3] for rule in rules)
    upper = min(score + pending, RATING_A_PLUS_MIN - 1)
    rating = rating_from_score(score)
    return rating if rating == rating_from_score(upper) else None


def policy_limitation(gaps: tuple[PolicyGap, ...], score: int | None) -> str:
    """Keep the subtotal visible even in reports that omit the grade without a letter."""
    if not gaps:
        if score is None:
            return "Insufficient measurements for a numeric grade. No domain grade."
        return "Published controls only. No delivery, TLS or quantum readiness inferred."
    reason = "redirect unevaluated" if "email.spf.delegated" in gaps else "lookup unavailable"
    detail = f"SPF {reason}. {_CONTROLS['email.spf'][3]} points unresolved."
    if score is None:
        return f"No policy grade. {detail}"
    if policy_rating(score, gaps) is None:
        return f"Provisional subtotal {score}. {detail}"
    return f"Published controls only. {detail}"


def _factor(source: str, label: str, points: int) -> ScoreFactor:
    return ScoreFactor(category=ScoreCategory.POLICY, factor=label, points=points, source=source)


def _usable(row: Evidence, rule: str, kind: str) -> bool:
    """A delivery or an unrelated TXT record cannot support a policy assessment."""
    record = row.dns
    if not record or record.rrtype != kind:
        return False
    if not record.usable_response:
        return False
    if rule == "email.mta_sts":
        return record.name.startswith("_mta-sts.")
    return rule != "email.dmarc" or record.name.startswith("_dmarc.")


def _secure_mx(record: DNSObservation) -> bool:
    """A reported secure NODATA permits implicit MX. NXDOMAIN does not (RFC 7672 §2.2.2)."""
    return record.dnssec == "secure" and record.status in {"answer", "nodata"}


def _secure_smtp_tlsa(row: Evidence) -> bool:
    """Require an affirmative association with reported secure DNSSEC for publication credit."""
    record = row.dns
    if not record or not record.name.startswith("_25._tcp."):
        return False
    return (record.rrtype, record.status, record.dnssec) == ("TLSA", "answer", "secure")


def _dane_anchor(rows: list[Evidence]) -> Evidence | None:
    """Recheck both reported DNSSEC states on replay. This does not authenticate a peer."""
    # One source labels the factor, but every linked route must still qualify.
    mx = []
    associations = []
    for row in rows:
        if row.dns and row.dns.rrtype == "MX":
            mx.append(row.dns)
        elif _secure_smtp_tlsa(row):
            associations.append(row)
        else:
            return None
    if len(mx) != 1 or not _secure_mx(mx[0]):
        return None
    return min(associations, key=_preference, default=None)


def policy_anchor(finding: Finding, sources: dict[str, Evidence]) -> Evidence | None:
    """Share one asset-bound source for the policy score and single-evidence exports."""
    if finding.rule_id not in _CONTROLS:
        return None
    kind = _CONTROLS[finding.rule_id][1]
    state = _control_state(finding)
    rows = []
    for ref in finding.evidence_ids:
        row = sources.get(ref)
        if not row or row.asset_id != finding.asset_id:
            return None
        rows.append(row)
    if finding.rule_id == "email.dane" and state == "observed":
        return _dane_anchor(rows)
    candidates = (row for row in rows if _usable(row, finding.rule_id, kind))
    return min(candidates, key=_preference, default=None)


def _preference(row: Evidence) -> tuple[bool, str]:
    """Prefer a positive RRset and use a stable reference to break ties."""
    return not (row.dns and row.dns.status == "answer"), row.id


def _dmarc_factor(source: str, request: Disposition) -> ScoreFactor:
    """Score the effective request once, whether imported or selected from DNS."""
    points = {"none": 0, "quarantine": 100, "reject": MAX_POINTS["dmarc"]}
    return _factor(source, f"DMARC · {request} requested", points[request])


def _dmarc_publication(row: Evidence, finding: Finding, state: str) -> ScoreFactor | None:
    """A review can be test-mode rejection. Require a positive record for any request."""
    request = finding.dmarc_request
    if state in {"observed", "review"}:
        if request is None or not row.dns or row.dns.status != "answer":
            return None
        if state == "review" and request == "reject":
            return None
        return _dmarc_factor(row.id, request)
    if state in {"missing", "invalid"}:
        return _factor(row.id, f"DMARC · {state}, control not established", 0)
    return None


def _contribution(finding: Finding, sources: dict[str, Evidence]) -> ScoreFactor | None:
    rule = finding.rule_id
    row = policy_anchor(finding, sources)
    if row is None or not row.dns:
        return None
    label, _, success, weight = _CONTROLS[rule]
    state = _control_state(finding)
    if rule == "email.dmarc":
        return _dmarc_publication(row, finding, state)
    # A saved policy text cannot establish authenticated retrieval or freshness.
    # Only the indicator earns publication credit. Recorded routes have a separate scope.
    eligible = state in _STS_PUBLICATION if rule == "email.mta_sts" else state == "observed"
    if eligible and row.dns.status == "answer":
        return _factor(row.id, f"{label} · {success}", weight)
    if _policy_zero(rule, state):
        return _factor(row.id, f"{label} · {state.replace('_', ' ')}, control not established", 0)
    return None


def policy_factors(evidence: Sequence[Evidence], findings: Sequence[Finding]) -> list[ScoreFactor]:
    """Keep one contribution per control, independent of finding and RRset order."""
    sources = {row.id: row for row in evidence}
    controls: dict[str, ScoreFactor] = {}
    for finding in findings:
        if part := _contribution(finding, sources):
            if finding.rule_id in controls:
                raise ValueError("duplicate publisher policy control")
            controls[finding.rule_id] = part
    return [controls[key] for key in sorted(controls)]


def _sts_points(route: MailRoute) -> int:
    """Keep indicator credit for unknown coverage, never for a known inactive route."""
    if route.sts_fetch != "validated":
        return MAX_POINTS["mta_sts"]
    if route.sts_mode != "enforce" or not route.sts_max_age or route.sts_mx_match is False:
        return 0
    return 125 if route.sts_mx_match else MAX_POINTS["mta_sts"]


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
    if request := receipt_request(context):
        factors.append(_dmarc_factor(row.id, request))
    return factors
