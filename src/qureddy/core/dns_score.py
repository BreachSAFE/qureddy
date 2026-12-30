# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Redacted direct policy observations → attributed DNS units → one scoped grade."""

from __future__ import annotations

from typing import TYPE_CHECKING, Literal

from pydantic import BaseModel, ConfigDict, Field, computed_field

from .dns import PINNED_SOURCE, VALIDATOR_SOURCE, dmarc_owner, transport_owners
from .dns_assets import DelegationState, compare_delegation
from .dns_budget import DMARC_POINTS, DNS_METHOD, MAX_POINTS, dns_policy_score
from .dns_inventory import INVENTORY_QUESTIONS
from .dns_publication import SMTP_PREFIX, SPF_CATCH_ALL_RULE, route_digest
from .email_routes import smtp_tlsa_state
from .quscore import QuRating, rating_from_score
from .quscore_factors import ScoreCategory, ScoreFactor
from .rules import rule_text

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from .dns import DNSObservation
    from .models import Evidence

DNS_POLICY = "dns.policy"
type DNSOutcome = Literal[
    "saved",
    "lookup_failed",
    "null_mx",
    "incomplete",
    "insecure_mx",
    "dnssec_gap",
    "dane_gap",
    "spf_broad_pass",
    "dmarc_missing",
    "dane_complete",
]

type _Index = dict[tuple[str, str], tuple[str, DNSObservation]]
_LABELS = {
    "spf": "SPF",
    "dmarc": "DMARC",
    "mta_sts": "MTA-STS",
    "tls_rpt": "TLS-RPT",
    "caa": "CAA",
    "dnssec": "DNSSEC",
    "dane": "DANE",
}


# These criteria describe direct publication. The other two require a trust decision.
_PUBLICATION = frozenset(MAX_POINTS) - {"dnssec", "dane"}


class DNSScore(BaseModel):
    """A partial score includes confirmed points and names every outstanding control."""

    model_config = ConfigDict(frozen=True)
    method: Literal["dns-policy-v2"]
    scope: Literal["dns"] = "dns"
    factors: list[ScoreFactor]
    outcome: DNSOutcome
    headline: str
    detail: str
    remediation: str | None = None
    delegation: DelegationState | None = Field(default=None, exclude_if=lambda value: value is None)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def reason(self) -> str:
        """Keep the observation and the action separate for finding importers."""
        return " ".join(part for part in (self.detail, self.progress, self.remediation) if part)

    @property
    def progress(self) -> str | None:
        """Share the provisional explanation across terminal, document and graph views."""
        if (maximum := self.completion_max) is None:
            return None
        return rule_text(DNS_POLICY, "provisional", score=str(self.score), maximum=str(maximum))

    def credit_state(self, category: str) -> str:
        """Distinguish measured credit from missing evidence and intentional Null MX."""
        limit = MAX_POINTS[category]
        points = next((f.points for f in self.factors if f.category == category), None)
        if points is None:
            if category == "dane" and self.outcome == "null_mx":
                return "not_applicable"
            return "credit_open"
        if points == 0:
            return "credit_zero"
        return "credit_full" if points == limit else "credit_partial"

    def credit_label(self, category: str) -> str:
        """Use the same registry label in the result table and the coverage panel."""
        return rule_text(DNS_POLICY, self.credit_state(category))

    def control_label(self, category: Literal["dnssec", "dane"]) -> str:
        """A measured zero is a gap. Missing evidence has no trust verdict."""
        for factor in self.factors:
            if factor.category == category:
                state = "verified" if factor.points else "gap"
                return rule_text(DNS_POLICY, f"{category}_{state}")
        return self.credit_label(category)

    def missing_labels(self) -> dict[str, str]:
        """Only missing rows need a control name separate from a measured factor."""
        return {_LABELS[key]: self.credit_label(key) for key in self.gaps}

    @computed_field  # type: ignore[prop-decorator]
    @property
    def units(self) -> int:
        """Total the control units before normalization."""
        return sum(f.points for f in self.factors)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def budget(self) -> int:
        """Use the same maximum for complete and incomplete coverage."""
        return sum(MAX_POINTS.values())

    @computed_field  # type: ignore[prop-decorator]
    @property
    def gaps(self) -> tuple[str, ...]:
        """Name every unanswered control in budget order."""
        measured = {f.category.value for f in self.factors}
        return tuple(key for key in MAX_POINTS if key not in measured)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def raw_score(self) -> int | None:
        """Normalize measured points on the shared scale."""
        return dns_policy_score({f.category.value: f.points for f in self.factors})

    @computed_field  # type: ignore[prop-decorator]
    @property
    def completion_max(self) -> int | None:
        """What full credit on open controls would add, keeping measured results fixed."""
        if not self.factors or not self.gaps or self.outcome == "null_mx":
            return None
        return dns_policy_score(
            {**MAX_POINTS, **{f.category.value: f.points for f in self.factors}}
        )

    @computed_field  # type: ignore[prop-decorator]
    @property
    def score(self) -> int | None:
        """DNS has no separate endpoint ceiling."""
        return self.raw_score

    @computed_field  # type: ignore[prop-decorator]
    @property
    def rating(self) -> QuRating | None:
        """Rate only a complete policy assessment."""
        return (
            rating_from_score(value)
            if not self.gaps and (value := self.score) is not None
            else None
        )

    @computed_field  # type: ignore[prop-decorator]
    @property
    def status(self) -> Literal["assessed", "provisional", "insufficient"]:
        """Distinguish incomplete coverage from a measured zero."""
        if not self.factors:
            return "insufficient"
        return "provisional" if self.gaps else "assessed"

    @computed_field  # type: ignore[prop-decorator]
    @property
    def publication(self) -> str:
        """Keep a missing answer out of the denominator and avoid grading a partial subset."""
        direct = [f for f in self.factors if f.category.value in _PUBLICATION]
        if not direct:
            return "No direct controls assessed"
        earned = sum(f.points for f in direct)
        if len(direct) < len(_PUBLICATION):
            return f"{earned} units earned · {len(direct)}/{len(_PUBLICATION)} assessed"
        budget = sum(MAX_POINTS[k] for k in _PUBLICATION)
        met = sum(f.points == MAX_POINTS[f.category.value] for f in direct)
        return f"{earned}/{budget} units · {met}/{len(direct)} criteria fully met"

    @computed_field  # type: ignore[prop-decorator]
    @property
    def coverage(self) -> str:
        """Count a measured zero once, independent of the points earned."""
        return f"{len(self.factors)}/{len(MAX_POINTS)} controls assessed"

    @computed_field  # type: ignore[prop-decorator]
    @property
    def readiness_scope(self) -> str:
        """DNS policy cannot determine the cryptography negotiated on a connection."""
        return "Outside DNS policy scope"

    def metadata(self) -> dict[str, str | int]:
        """Publish measured zeros, omitting any unassessed control."""
        fields: dict[str, str | int] = {
            "headline": self.headline,
            "dns_outcome": self.outcome,
            "quscore_method": self.method,
            "quscore_scope": self.scope,
            "quscore_status": self.status,
            "quscore_units": self.units,
            "quscore_budget": self.budget,
            "quscore_publication": self.publication,
            "quscore_coverage": self.coverage,
            "quscore_readiness": self.readiness_scope,
        }
        fields.update({f"quscore_{f.category}_units": f.points for f in self.factors})
        if self.gaps:
            fields["quscore_gaps"] = ",".join(self.gaps)
        if self.completion_max is not None:
            fields["quscore_completion_max"] = self.completion_max
        return fields


def _factor(key: str, source: str, detail: str, units: int) -> ScoreFactor:
    return ScoreFactor(
        category=ScoreCategory(key),
        factor=f"{_LABELS[key]} · {detail}",
        points=units,
        source=source,
    )


def _direct(key: str, ref: str, row: DNSObservation) -> ScoreFactor | None:
    if not row.usable_response or (row.status == "nxdomain" and key in {"spf", "caa"}):
        return None
    if key == "caa":
        restricted = row.caa.restricts_issuance if row.caa else False
        if restricted is None:
            return None
        detail = "direct issue restriction" if restricted else "no direct issue restriction"
        return _factor(key, ref, detail, MAX_POINTS[key] if restricted else 0)
    decision = row.publication
    if not decision or decision.control != key or decision.state == "delegated":
        return None
    state = decision.state
    if key == "dmarc":
        return _factor(key, ref, f"direct policy {state}", DMARC_POINTS.get(state, 0))
    detail = {
        ("spf", "observed"): "hard-fail fallback",
        ("spf", "broad_pass"): "catch-all pass",
        ("spf", "review"): "no hard-fail fallback",
        ("tls_rpt", "observed"): "reporting destination published",
        ("mta_sts", "indicator"): "indicator only",
    }.get((key, state), state)
    units = MAX_POINTS[key] if state in {"observed", "indicator"} else 0
    return _factor(key, ref, detail, units)


def _trusted(row: DNSObservation) -> bool:
    """Only a live check may call this. Missing AD alone cannot establish insecurity."""
    if not row.usable_response:
        return False
    if row.source == PINNED_SOURCE:
        return row.status == "answer" and row.dnssec == "secure"
    return row.source == VALIDATOR_SOURCE and (
        row.dnssec == "secure" or row.unsigned_delegation is not None or row.optout_span is not None
    )


def _trust(rows: _Index, required: Sequence[tuple[str, str]]) -> ScoreFactor | None:
    if not set(required).issubset(rows):
        return None
    selected = [rows[q] for q in required]
    if not all(_trusted(row) for _, row in selected):
        return None
    for ref, row in selected:
        if row.optout_span:
            return _factor("dnssec", ref, "verified NSEC3 Opt-Out", 0)
        if row.unsigned_delegation:
            return _factor("dnssec", ref, "proven unsigned delegation", 0)
    pinned = all(row.source == PINNED_SOURCE for _, row in selected)
    detail = "pinned policy RRsets" if pinned else "resolver-authenticated policy responses"
    return _factor("dnssec", selected[0][0], detail, MAX_POINTS["dnssec"])


def _dane(rows: _Index, domain: str) -> ScoreFactor | None:
    """Require the complete MX-bound set. Query limits cannot inflate a partial result."""
    if (selection := rows.get((domain, "MX"))) is None:
        return None
    ref, mx = selection
    if not _trusted(mx) or not mx.publication or mx.publication.state != "routes":
        return None
    if mx.dnssec == "insecure":
        return _factor("dane", ref, "insecure MX selection", 0)
    expected = set(mx.publication.route_digests)
    routes = sorted(
        (owner, source, row)
        for (owner, kind), (source, row) in rows.items()
        if kind == "TLSA" and owner.startswith(SMTP_PREFIX) and route_digest(owner) in expected
    )
    if len(routes) != len(expected) or not all(_trusted(row) for _, _, row in routes):
        return None
    for _, source, row in routes:
        state = smtp_tlsa_state(row)
        if state != "published":
            return _factor("dane", source, f"route TLSA {state}", 0)
    return _factor("dane", routes[0][1], "usable TLSA on every selected route", MAX_POINTS["dane"])


def _outcome(
    rows: _Index, domain: str, decisions: Mapping[str, ScoreFactor | None], *, live: bool
) -> DNSOutcome:
    """An insecure MX already explains the DANE gap. Report that cause once."""
    if not live:
        return "saved"
    if not any(
        row.usable_response for _, row in rows.values() if row.rrtype not in INVENTORY_QUESTIONS
    ):
        return "lookup_failed"
    mx = rows.get((domain, "MX"))
    if mx and mx[1].publication and mx[1].publication.state == "null_mx":
        return "null_mx"
    dane = decisions.get("dane")
    if mx and mx[1].dnssec == "insecure" and dane is not None:
        return "insecure_mx"
    return _coverage_outcome(rows, domain, decisions)


def _coverage_outcome(
    rows: _Index, domain: str, decisions: Mapping[str, ScoreFactor | None]
) -> DNSOutcome:
    """Report sender policy gaps before highlighting a fully signed route."""
    if any(decisions.get(k) is None for k in MAX_POINTS):
        return "incomplete"
    if (dnssec := decisions.get("dnssec")) and dnssec.points == 0:
        return "dnssec_gap"
    if (dane := decisions.get("dane")) and dane.points == 0:
        return "dane_gap"
    spf = rows[domain, "TXT"][1].publication
    dmarc = rows[dmarc_owner(domain), "TXT"][1].publication
    if spf and spf.state == "broad_pass":
        return "spf_broad_pass"
    if dmarc and dmarc.state == "missing":
        return "dmarc_missing"
    return "dane_complete"


def _delegation(rows: _Index, domain: str) -> DelegationState | None:
    """Compare one resolver's delegation signals. Mixed digest sets need a separate review."""
    if not all((domain, kind) in rows for kind in INVENTORY_QUESTIONS):
        return None
    answers = {kind: rows[domain, kind][1] for kind in INVENTORY_QUESTIONS}
    if any(not _trusted(r) or r.delete_signal for r in answers.values()):
        return None
    return compare_delegation(answers)


def _verification_steps(rows: _Index, gaps: Sequence[str]) -> str | None:
    """Keep one concrete example per action, even for domains with many routes."""
    steps: dict[str, str] = {}
    for (_, kind), (_, row) in sorted(rows.items()):
        if row.source == "system-resolver":
            return rule_text(DNS_POLICY, "resolver_action", outcome="incomplete")
        if kind == "TLSA" and "dane" in gaps:
            if not row.usable_response:
                steps.setdefault("tlsa_lookup", row.name)
            elif row.status in {"nxdomain", "nodata"}:
                steps.setdefault("tlsa_absent", row.name)
        elif kind in {"TXT", "CAA", "MX"} and "dnssec" in gaps and not _trusted(row):
            steps.setdefault("trust_lookup", row.name)
    return (
        " ".join(
            rule_text(DNS_POLICY, field, outcome="incomplete", owner=owner)
            for field, owner in steps.items()
        )
        or None
    )


def _assessment(
    rows: _Index, domain: str, decisions: Mapping[str, ScoreFactor | None], *, live: bool
) -> DNSScore:
    """Resolve wording once, before any format or finding selects its fields."""
    outcome = _outcome(rows, domain, decisions, live=live)
    delegation = _delegation(rows, domain) if live else None

    def text(field: str, **values: str) -> str:
        if outcome == "spf_broad_pass":
            key = {"headline": "title", "detail": "description"}.get(field, field)
            return rule_text(SPF_CATCH_ALL_RULE, key)
        return rule_text(DNS_POLICY, field, outcome=outcome, **values)

    action = None
    if outcome == "dane_complete":
        publication = rows[domain, "MX"][1].publication
        if not publication or not publication.route_digests:
            raise ValueError("DANE coverage requires published mail routes")
        count = len(publication.route_digests)
        headline = text("single") if count == 1 else text("headline", count=str(count))
    else:
        headline = text("headline")

    if outcome == "incomplete":
        gaps = [k for k in MAX_POINTS if decisions.get(k) is None]
        detail = text("detail", gaps=", ".join(_LABELS[k] for k in gaps))
        action = _verification_steps(rows, gaps)
    else:
        detail = text("detail")
    if outcome == "insecure_mx":
        mx = rows[domain, "MX"][1]
        if delegation == "parent_missing" and (mx.unsigned_delegation or mx.optout_span) == domain:
            detail = text("parent_detail")
            action = text("parent_action", zone=domain)
        else:
            action = text("remediation", zone=mx.unsigned_delegation or mx.optout_span or mx.name)
    elif outcome in {"dnssec_gap", "dane_gap", "spf_broad_pass", "dmarc_missing"}:
        action = text("remediation")
    return DNSScore(
        method=DNS_METHOD,
        outcome=outcome,
        delegation=delegation,
        headline=headline,
        detail=detail,
        remediation=action,
        factors=[factor for key in MAX_POINTS if (factor := decisions.get(key)) is not None],
    )


def assess_dns(domain: str, rows: Mapping[str, DNSObservation], *, live: bool) -> DNSScore:
    """Replay the same policy from public evidence, without additional resolver access."""
    index: _Index = {(r.name, r.rrtype): (ref, r) for ref, r in rows.items()}
    if len(index) != len(rows):
        raise ValueError("duplicate DNS question")
    sts, rpt = transport_owners(domain)
    direct = {
        "spf": (domain, "TXT"),
        "dmarc": (dmarc_owner(domain), "TXT"),
        "mta_sts": (sts, "TXT"),
        "tls_rpt": (rpt, "TXT"),
        "caa": (domain, "CAA"),
    }
    decisions = {
        key: _direct(key, *index[question]) for key, question in direct.items() if question in index
    }
    if live:
        decisions["dnssec"] = _trust(index, [*direct.values(), (domain, "MX")])
        decisions["dane"] = _dane(index, domain)
    return _assessment(index, domain, decisions, live=live)


def score_dns(domain: str, evidence: Sequence[Evidence], *, live: bool) -> DNSScore:
    """Keep every source reference bound to exactly one DNS observation."""
    rows = {e.id: e.dns for e in evidence if e.dns is not None}
    if len(rows) != len(evidence) or not rows:
        raise ValueError("expected distinct DNS evidence")
    return assess_dns(domain, rows, live=live)
