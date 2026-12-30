# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Redacted direct policy observations → attributed DNS units → one scoped grade."""

from __future__ import annotations

from typing import TYPE_CHECKING, Literal

from pydantic import BaseModel, ConfigDict, computed_field

from .dns import PINNED_SOURCE, VALIDATOR_SOURCE, dmarc_owner, transport_owners
from .dns_budget import DMARC_POINTS, DNS_METHOD, MAX_POINTS, dns_policy_score
from .dns_publication import SMTP_PREFIX, route_digest
from .email_routes import smtp_tlsa_state
from .quscore import QuRating, rating_from_score
from .quscore_factors import ScoreCategory, ScoreFactor

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from .dns import DNSObservation
    from .models import Evidence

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
    """A gap removes the grade, while leaving measured units and provenance available."""

    model_config = ConfigDict(frozen=True)
    method: Literal["dns-policy-v1"]
    scope: Literal["dns"] = "dns"
    factors: list[ScoreFactor]
    headline: str
    reason: str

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
        """Normalize a complete profile once on the shared scale."""
        return dns_policy_score({f.category.value: f.points for f in self.factors})

    @computed_field  # type: ignore[prop-decorator]
    @property
    def score(self) -> int | None:
        """DNS has no separate endpoint ceiling."""
        return self.raw_score

    @computed_field  # type: ignore[prop-decorator]
    @property
    def rating(self) -> QuRating | None:
        """Rate only a complete policy assessment."""
        return rating_from_score(value) if (value := self.score) is not None else None

    @computed_field  # type: ignore[prop-decorator]
    @property
    def status(self) -> Literal["assessed", "insufficient"]:
        """Distinguish incomplete coverage from a measured zero."""
        return "insufficient" if self.gaps else "assessed"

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


def _summary(
    rows: _Index,
    domain: str,
    decisions: Mapping[str, ScoreFactor | None],
    *,
    live: bool,
) -> tuple[str, str]:
    """Describe the measured publication and its effect on senders using DANE."""
    if not live:
        return "Saved DNS records", "Run a live DNS check to verify the signatures and mail routes."
    if not any(row.usable_response for _, row in rows.values()):
        return "DNS lookups failed", "The resolver returned no usable answers."
    gaps = [_LABELS[k] for k in MAX_POINTS if decisions.get(k) is None]
    mx = rows.get((domain, "MX"))
    publication = mx[1].publication if mx else None
    if publication and publication.state == "null_mx":
        return "Null MX record published", "The domain signals that it accepts no inbound mail."
    if gaps:
        reason = "Unresolved controls include " + ", ".join(gaps) + "."
        if any(row.source == "system-resolver" for _, row in rows.values()):
            reason += " Use Unbound or configure a trusted DNS validator."
        return "DNS assessment incomplete", reason
    if mx is None:
        raise ValueError("complete DNS assessment requires MX evidence")
    return _routing_summary(mx[1], decisions)


def _routing_summary(
    mx: DNSObservation, decisions: Mapping[str, ScoreFactor | None]
) -> tuple[str, str]:
    """Name the trust boundary before describing individual mail routes."""
    if mx.dnssec == "insecure":
        zone = mx.unsigned_delegation or mx.optout_span or mx.name
        return (
            "Mail routing lacks DNSSEC protection",
            "Senders cannot verify the MX records through DNSSEC. Check the DS record "
            f"for {zone} with the domain registrar.",
        )
    if (dnssec := decisions.get("dnssec")) and dnssec.points == 0:
        return (
            "DNSSEC coverage is incomplete",
            "Check the delegation for each policy record marked insecure.",
        )
    if (dane := decisions.get("dane")) and dane.points == 0:
        return (
            "DANE coverage is incomplete",
            "Check DNSSEC and the TLSA records for each mail server on port 25.",
        )
    publication = mx.publication
    if not publication or not publication.route_digests:
        raise ValueError("DANE coverage requires published mail routes")
    count = len(publication.route_digests)
    routes = "the mail route" if count == 1 else f"all {count} mail routes"
    return (
        f"DANE covers {routes}",
        "DNSSEC authenticates the mail routes and TLSA records. Senders using DANE "
        "can verify the receiving server before delivering mail.",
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
    factors = [factor for key in MAX_POINTS if (factor := decisions.get(key)) is not None]
    headline, reason = _summary(index, domain, decisions, live=live)
    return DNSScore(method=DNS_METHOD, factors=factors, headline=headline, reason=reason)


def score_dns(domain: str, evidence: Sequence[Evidence], *, live: bool) -> DNSScore:
    """Keep every source reference bound to exactly one DNS observation."""
    rows = {e.id: e.dns for e in evidence if e.dns is not None}
    if len(rows) != len(evidence) or not rows:
        raise ValueError("expected distinct DNS evidence")
    return assess_dns(domain, rows, live=live)
