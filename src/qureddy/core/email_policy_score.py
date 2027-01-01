# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Publisher findings or a saved route → policy points and unresolved checks.

Keep each receipt's policy separate from the domain-wide DNS assessment.
Only structured results can support points or a pending check.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Literal

from qureddy.core.dns import response_for
from qureddy.core.dns_budget import DMARC_POINTS, MAX_POINTS
from qureddy.core.email_dmarc import receipt_request
from qureddy.core.email_routes import dane_anchor
from qureddy.core.email_sts import STSObservation
from qureddy.core.quscore import QUSCORE_MIN, RATING_A_PLUS_MIN
from qureddy.core.quscore_factors import ScoreCategory, ScoreFactor

if TYPE_CHECKING:
    from collections.abc import Iterator, Sequence

    from qureddy.core.dns import DNSObservation
    from qureddy.core.email_policy import DeliveryContext, Disposition, DMARCAlternatives, MailRoute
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
_STS_PUBLICATION = {"indicator", "mx_unknown", "unverified", "fetch_failed"}
_STS_INACTIVE = {"testing", "none", "zero_lifetime"}
_STS_ENFORCE = 125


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


type PolicyGap = Literal[
    "email.dane.unassessed",
    "email.dmarc.unassessed",
    "email.route.tlsa_unavailable",
    "email.mta_sts.unassessed",
    "email.mta_sts.fetch_failed",
    "email.mta_sts.mx_unknown",
    "email.spf.unassessed",
    "email.spf.delegated",
    "email.tls_rpt.unassessed",
]
_GAP_REASON: dict[PolicyGap, str] = {
    "email.dane.unassessed": "DANE publication unassessed.",
    "email.dmarc.unassessed": "DMARC request unresolved.",
    "email.route.tlsa_unavailable": "Saved TLSA peer association unavailable.",
    "email.mta_sts.unassessed": "MTA-STS indicator unassessed.",
    "email.mta_sts.fetch_failed": "MTA-STS policy retrieval failed.",
    "email.mta_sts.mx_unknown": "MTA-STS MX coverage unknown.",
    "email.spf.unassessed": "SPF lookup unavailable.",
    "email.spf.delegated": "SPF redirect unevaluated.",
    "email.tls_rpt.unassessed": "TLS-RPT publication unassessed.",
}
_PARTIAL_STS = {"email.mta_sts.fetch_failed", "email.mta_sts.mx_unknown"}


def _dns_questions(rows: list[Evidence]) -> Iterator[DNSObservation]:
    """Keep failed lookups when determining whether a policy check ran."""
    return (row.dns for row in rows if row.dns is not None)


def _attempted(finding: Finding, rows: list[Evidence]) -> bool:
    """Shared MX and apex references do not establish an attempted policy TXT lookup."""
    observations = _dns_questions(rows)
    if finding.rule_id == "email.dane":
        return any(record.rrtype == "MX" for record in observations)
    questions = [record for record in observations if _question(record, finding.rule_id, "TXT")]
    if finding.finding_type in _PARTIAL_STS:
        return any(_pending_sts(question, rows, finding.finding_type) for question in questions)
    return bool(questions)


def pending_policy(
    evidence: Sequence[Evidence], findings: Sequence[Finding]
) -> tuple[PolicyGap, ...]:
    """Posture and scoring must see the same set of attempted DNS checks."""
    return publisher_uncertainty(evidence, findings)[0]


def publisher_uncertainty(
    evidence: Sequence[Evidence], findings: Sequence[Finding]
) -> tuple[tuple[PolicyGap, ...], DMARCAlternatives | None]:
    """Only the selected publisher answer can constrain an unresolved DMARC request."""
    alternatives = None
    sources = {row.id: row for row in evidence}
    checks = {item.finding_type: item for item in findings}
    gaps: dict[str, PolicyGap] = {}
    for gap in _GAP_REASON:
        rule = gap.rpartition(".")[0]
        finding = checks.get(gap)
        if rule not in _CONTROLS or not finding or finding.rule_id != rule:
            continue
        rows = _linked(finding, sources)
        if _attempted(finding, rows):
            gaps[rule] = gap
            if rule == "email.dmarc" and _publisher_txt(rows, "unassessed"):
                alternatives = finding.dmarc_alternatives
    return tuple(sorted(gaps.values())), alternatives


def _gap_points(rule: str, gap: PolicyGap, alternatives: DMARCAlternatives | None) -> int:
    """A DNS indicator earns 25 now. Only the remainder of an attempted check is open."""
    if gap == "email.route.tlsa_unavailable":
        return MAX_POINTS["dane"]
    if gap == "email.dmarc.unassessed" and alternatives:
        low, high = sorted(DMARC_POINTS[value] for value in alternatives)
        return high - low
    weight = _CONTROLS[rule][3]
    return _STS_ENFORCE - weight if gap in _PARTIAL_STS else weight


def _unresolved_points(gaps: tuple[PolicyGap, ...], alternatives: DMARCAlternatives | None) -> int:
    """Count each unresolved policy once, even if several checks are pending."""
    points = {}
    for gap in gaps:
        rule = gap.rpartition(".")[0]
        points[rule] = _gap_points(rule, gap, alternatives)
    return sum(points.values())


def policy_limitation(
    gaps: tuple[PolicyGap, ...], score: int | None, alternatives: DMARCAlternatives | None
) -> str:
    """Keep the scope and score range visible when unresolved controls preclude a letter."""
    boundary = (
        "This score excludes SMTP transport and message signatures. No quantum readiness inferred."
    )
    if not gaps:
        if score is None:
            return f"Insufficient policy evidence. No domain grade. {boundary}"
        return f"Published controls only. {boundary}"
    reason = " ".join(_GAP_REASON[gap] for gap in gaps)
    pending = _unresolved_points(gaps, alternatives)
    if score is None:
        return f"No policy grade. {reason} {pending} points unresolved. {boundary}"
    # An inactive or mismatched policy can also remove the indicator credit.
    at_risk = MAX_POINTS["mta_sts"] if _PARTIAL_STS.intersection(gaps) else 0
    lower = max(score - at_risk, QUSCORE_MIN)
    upper = min(score + pending, RATING_A_PLUS_MIN - 1)
    subject = "saved route" if "email.route.tlsa_unavailable" in gaps else "published controls only"
    return (
        f"Provisional subtotal {score} for {subject}. {reason} {pending} points unresolved. "
        f"Possible policy score {lower} to {upper}. {boundary}"
    )


def _factor(source: str, label: str, points: int) -> ScoreFactor:
    return ScoreFactor(category=ScoreCategory.POLICY, factor=label, points=points, source=source)


def _question(record: DNSObservation, rule: str, kind: str) -> bool:
    """Match the question even when the lookup failed and cannot earn points."""
    if record.rrtype != kind:
        return False
    if rule == "email.mta_sts":
        return record.name.startswith("_mta-sts.")
    return rule != "email.dmarc" or record.name.startswith("_dmarc.")


def _usable(row: Evidence, rule: str, kind: str) -> bool:
    """A delivery or an unrelated TXT record cannot support a policy assessment."""
    return bool(row.dns and row.dns.usable_response and _question(row.dns, rule, kind))


def _live_sts(indicator: DNSObservation, rows: list[Evidence]) -> STSObservation | None:
    """A saved policy body cannot establish HTTPS origin, freshness or a fetch attempt."""
    if indicator.status != "answer" or not indicator.usable_response:
        return None
    domain = indicator.name.removeprefix("_mta-sts.")
    for row in rows:
        if (
            row.evidence_type == "email.mta_sts.policy"
            and isinstance(row.email, STSObservation)
            and row.email.domain == domain
        ):
            return row.email
    return None


def _pending_sts(indicator: DNSObservation, rows: list[Evidence], kind: str) -> bool:
    """A pending fetch or MX match can change the indicator contribution in either direction."""
    policy = _live_sts(indicator, rows)
    if policy is None:
        return False
    if kind == "email.mta_sts.fetch_failed":
        return policy.result != "validated"
    return policy.mode == "enforce" and bool(policy.max_age) and policy.mx_match is None


def _sts_anchor(indicator: Evidence | None, rows: list[Evidence]) -> Evidence | None:
    """Bind the authenticated enforce policy to both its positive indicator and MX question."""
    if not indicator or not indicator.dns:
        return None
    policy = _live_sts(indicator.dns, rows)
    if not policy or not policy.applies_to(indicator.dns.name.removeprefix("_mta-sts.")):
        return None
    return indicator if _has_mx_selection(rows, policy.domain) else None


def _has_mx_selection(rows: list[Evidence], domain: str) -> bool:
    """An explicit or implicit MX supplies the route for MTA-STS enforcement."""
    mx = response_for(_dns_questions(rows), domain, "MX")
    return mx is not None and mx.usable_response and mx.status in {"answer", "nodata"}


def _linked(finding: Finding, sources: dict[str, Evidence]) -> list[Evidence]:
    """Require all references to belong to the same reporting asset."""
    rows = []
    for ref in finding.evidence_ids:
        row = sources.get(ref)
        if not row or row.asset_id != finding.asset_id:
            return []
        rows.append(row)
    return rows


def _publisher_txt(rows: list[Evidence], state: str) -> Evidence | None:
    """The selected DMARC publisher precedes tree-walk and author-existence questions."""
    if not rows or not _usable(rows[0], "email.dmarc", "TXT"):
        return None
    if state == "missing":
        return rows[0]
    return rows[0] if rows[0].dns and rows[0].dns.status == "answer" else None


def _preferred_answer(rows: list[Evidence], rule: str, kind: str) -> Evidence | None:
    """Select a deterministic anchor among usable responses to this question."""
    candidates = (row for row in rows if _usable(row, rule, kind))
    return min(candidates, key=_preference, default=None)


def policy_anchor(finding: Finding, sources: dict[str, Evidence]) -> Evidence | None:
    """Share one asset-bound source for the policy score and single-evidence exports."""
    if finding.rule_id not in _CONTROLS:
        return None
    kind = _CONTROLS[finding.rule_id][1]
    state = _control_state(finding)
    rows = _linked(finding, sources)
    if finding.rule_id == "email.dmarc":
        return _publisher_txt(rows, state)
    if finding.rule_id == "email.dane":
        return dane_anchor(rows, state)
    anchor = _preferred_answer(rows, finding.rule_id, kind)
    if finding.rule_id == "email.mta_sts" and state == "observed":
        return _sts_anchor(anchor, rows)
    return anchor


def _preference(row: Evidence) -> tuple[bool, str]:
    """Prefer a positive RRset and use a stable reference to break ties."""
    return not (row.dns and row.dns.status == "answer"), row.id


def _dmarc_factor(source: str, request: Disposition) -> ScoreFactor:
    """Score the effective request once, whether imported or selected from DNS."""
    return _factor(source, f"DMARC · {request} requested", DMARC_POINTS[request])


def _dmarc_floor(source: str, choices: DMARCAlternatives) -> ScoreFactor | None:
    """Only credit the minimum guaranteed by both requests. The remainder stays open."""
    if choices[0] == choices[1]:
        raise ValueError("identical DMARC requests must be assessed once")
    floor = min(DMARC_POINTS[value] for value in choices)
    return _factor(source, "DMARC · at least quarantine requested", floor) if floor else None


def _dmarc_publication(row: Evidence, finding: Finding, state: str) -> ScoreFactor | None:
    """policy_anchor already required a positive TXT answer for any request."""
    request = finding.dmarc_request
    if finding.dmarc_alternatives:
        if request is not None or state != "unassessed":
            raise ValueError("a resolved DMARC request cannot have alternatives")
        return _dmarc_floor(row.id, finding.dmarc_alternatives)
    if state in {"observed", "review"}:
        if request is None:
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
    if rule == "email.mta_sts" and state == "observed":
        return _factor(row.id, "MTA-STS · authenticated enforce policy covers MX", _STS_ENFORCE)
    # Without an authenticated policy and MX match, only the indicator qualifies.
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


def _route_sts(route: MailRoute) -> tuple[int, PolicyGap | None]:
    """An indicator or expired cache alone does not establish a retrieval attempt."""
    indicator = MAX_POINTS["mta_sts"]
    if route.sts_fetch in {"failed", "unavailable"}:
        return indicator, "email.mta_sts.fetch_failed"
    if route.sts_fetch != "validated":
        return indicator, None
    if route.sts_mode != "enforce" or not route.sts_max_age or route.sts_mx_match is False:
        return 0, None
    if route.sts_mx_match is None:
        return indicator, "email.mta_sts.mx_unknown"
    return _STS_ENFORCE, None


def _route_policy(
    source: str, route: MailRoute | None
) -> tuple[list[ScoreFactor], list[PolicyGap]]:
    """Keep recorded enforcement and peer checks independent of DNS publication."""
    factors: list[ScoreFactor] = []
    gaps: list[PolicyGap] = []
    if route is None:
        return factors, gaps
    if route.sts_id:
        points, gap = _route_sts(route)
        factors.append(_factor(source, "Recorded MTA-STS route policy", points))
        if gap:
            gaps.append(gap)
    if route.tlsa in {"match", "mismatch"}:
        points = MAX_POINTS["dane"] if route.tlsa == "match" else 0
        factors.append(_factor(source, f"Recorded TLSA {route.tlsa}", points))
    elif route.tlsa == "unavailable" and route.dnssec not in {"insecure", "bogus"}:
        gaps.append("email.route.tlsa_unavailable")
    return factors, gaps


def context_policy(
    row: Evidence, context: DeliveryContext
) -> tuple[list[ScoreFactor], tuple[PolicyGap, ...], DMARCAlternatives | None]:
    """Keep attempted checks and their provisional points on this receipt alone."""
    factors, gaps = _route_policy(row.id, context.route)
    request = receipt_request(context)
    if isinstance(request, tuple):
        gaps.append("email.dmarc.unassessed")
        if floor := _dmarc_floor(row.id, request):
            factors.append(floor)
    elif request:
        factors.append(_dmarc_factor(row.id, request))
    return factors, tuple(sorted(gaps)), request if isinstance(request, tuple) else None
