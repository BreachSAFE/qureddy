# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Effective publisher requests and saved route outcomes → reachable policy bands.

These are arithmetic and selection boundary inputs. No files, resolver or mail server
are involved in the policy engine's choice between possible saved outcomes.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

import pytest

from qureddy.core.dns import DNSRecord
from qureddy.core.email import EmailReceipt
from qureddy.core.email_policy import DeliveryContext, MailPolicy, MailRoute
from qureddy.core.email_score import EmailScore, delivery_scores, publisher_score
from qureddy.core.models import EmailDomainTarget, Finding
from qureddy.scanners.common.assets import build_domain_asset
from qureddy.scanners.email.domain_report import domain_evidence, domain_findings
from qureddy.scanners.email.session import session_evidence

_AUTHOR = "news.qureddy.test"
_PARENT = "qureddy.test"
_ASSET = build_domain_asset(
    EmailDomainTarget(host=_AUTHOR, original_input=_AUTHOR, locator=f"email://{_AUTHOR}")
)
_WHEN = datetime(2026, 12, 24, tzinfo=UTC)


def _route() -> MailRoute:
    return MailRoute(observed_at=_WHEN, recipient_domain=_AUTHOR, mx=f"mx.{_AUTHOR}", sts_id="one")


def _saved(route: MailRoute | None, policy: MailPolicy | None = None) -> EmailScore:
    context = DeliveryContext(
        run_id="a" * 32,
        dkim_examination="unexamined",
        author_domain=_AUTHOR,
        policy=policy,
        route=route,
    )
    row = session_evidence(context, _ASSET)
    return delivery_scores((row,), {})[row.id]


@pytest.mark.parametrize(
    ("result", "expected", "letter"),
    [("unavailable", 425, None), ("mismatch", 425, "F"), ("match", 550, "D"), (None, 425, "F")],
)
def test_saved_peer_check_keeps_only_attempted_uncertainty(
    result: Literal["unavailable", "match", "mismatch"] | None, expected: int, letter: str | None
) -> None:
    route = MailRoute(
        **_route().model_dump(exclude_none=True),
        sts_fetch="validated",
        sts_mode="enforce",
        sts_max_age=3600,
        sts_mx_match=True,
        dnssec="secure",
        tlsa=result,
    )
    grade = _saved(route)
    assert (grade.score, grade.rating) == (expected, letter)
    if result == "unavailable":
        assert grade.status == "provisional"
        assert grade.policy_gaps == ("email.route.tlsa_unavailable",)
        assert "125 points unresolved" in grade.limitation
    else:
        assert grade.policy_gaps == ()


def _txt(name: str, *values: str) -> DNSRecord:
    return DNSRecord(
        name=name,
        source="policy",
        observed_at=_WHEN,
        rrtype="TXT",
        status="answer" if values else "nodata",
        values=values,
    )


def _published(tags: str, *, indicator: bool) -> tuple[Finding, EmailScore]:
    records = [
        _txt(f"_dmarc.{_AUTHOR}"),
        _txt(f"_dmarc.{_PARENT}", f"v=DMARC1; {tags}; psd=n"),
    ]
    if indicator:
        records.append(_txt(f"_mta-sts.{_AUTHOR}", "v=STSv1; id=one"))
    receipt = EmailReceipt(domain=_AUTHOR, dns=tuple(records))
    rows = tuple(domain_evidence(receipt, _ASSET))
    findings = tuple(domain_findings(receipt, _ASSET, rows))
    score = publisher_score(rows, findings)
    assert score
    dmarc = next(f for f in findings if f.rule_id == "email.dmarc")
    return dmarc, score


@pytest.mark.parametrize("use_sp", [False, True])
def test_same_effective_request_scores_zero_without_claiming_author_existence(
    *, use_sp: bool
) -> None:
    parent = "p=reject; sp=quarantine" if use_sp else "p=quarantine"
    finding, published = _published(f"{parent}; np=none; t=y", indicator=use_sp)
    policy = MailPolicy(
        policy_domain=_PARENT,
        dmarc="reject" if use_sp else "quarantine",
        sp="quarantine" if use_sp else None,
        np="none",
        t="y",
    )
    assert finding.dmarc_request == "none"
    assert "existence unknown" in finding.description
    assert "p=" not in finding.title
    for grade in (published, _saved(_route() if use_sp else None, policy)):
        assert (grade.score, grade.rating) == (325 if use_sp else 300, "F")
        assert not grade.policy_gaps
        assert any(item.points == 0 and "DMARC" in item.factor for item in grade.factors)


@pytest.mark.parametrize(
    ("tags", "effective", "points"),
    [
        ("p=quarantine", "quarantine", 100),
        ("p=reject; t=y", "quarantine", 100),
        ("p=reject", "reject", 150),
    ],
)
def test_unresolved_inheritance_is_bounded_by_effective_choices(
    tags: str, effective: str, points: int
) -> None:
    finding, published = _published(f"{tags}; np=none", indicator=True)
    policy = MailPolicy(
        policy_domain=_PARENT,
        dmarc="reject" if "reject" in tags else "quarantine",
        np="none",
        t="y" if "t=y" in tags else None,
    )
    assert finding.dmarc_request is None
    assert finding.dmarc_alternatives == (effective, "none")
    for grade in (published, _saved(_route(), policy)):
        assert (grade.score, grade.rating, grade.status) == (325, None, "provisional")
        assert grade.policy_gaps == ("email.dmarc.unassessed",)
        assert f"{points} points unresolved" in grade.limitation
        assert EmailScore.model_validate_json(grade.model_dump_json()) == grade


def test_subdomain_guarantees_at_least_quarantine_regardless_of_existence() -> None:
    finding, published = _published("p=reject; np=quarantine", indicator=True)
    policy = MailPolicy(policy_domain=_PARENT, dmarc="reject", np="quarantine")
    assert finding.dmarc_alternatives == ("reject", "quarantine")
    for grade in (published, _saved(_route(), policy)):
        assert (grade.score, grade.rating, grade.status) == (425, None, "provisional")
        assert grade.dmarc_alternatives == finding.dmarc_alternatives
        assert "50 points unresolved" in grade.limitation
