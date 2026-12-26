# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Typed SMTP verdicts and child assets → canonical hashes → Nuclei and Prisma keys."""

from __future__ import annotations

import csv
from datetime import UTC, datetime
from io import StringIO
from typing import TYPE_CHECKING

import pytest

from qureddy.core.email import EmailReceipt, MailDelivery
from qureddy.core.email_policy import MailPolicy, MailSession
from qureddy.core.ids import finding_identity_hash
from qureddy.output.csv_prisma import render_prisma_csv
from qureddy.output.nuclei_jsonl import nuclei_event
from qureddy.scanners.email.publisher import policy_target
from qureddy.scanners.email.report import _build_report

if TYPE_CHECKING:
    from qureddy.core.email_policy import CertificateValidation, Disposition
    from qureddy.core.models import ScanResult

_TARGET = policy_target("qureddy.test")
_NOW = datetime(2026, 12, 25, tzinfo=UTC)
_CHECKS: tuple[CertificateValidation | None, ...] = ("pass", "fail", "unchecked", None)


def _keys(report: ScanResult, rule: str) -> dict[str, tuple[str, str, str]]:
    """Compare the native digest and both import fields by asset, independent of order."""
    output = StringIO()
    render_prisma_csv(report, output)
    names = {r["finding_id"]: r["Policy Name"] for r in csv.DictReader(StringIO(output.getvalue()))}
    keys = {}
    for finding in report.findings:
        if finding.rule_id == rule:
            event = nuclei_event(report, finding)
            assert event.host == event.matched_at == _TARGET.host
            digest = finding_identity_hash(finding)
            assert digest == finding.finding_hash
            keys[finding.asset_id] = digest, event.template_id, names[finding.id]
    return keys


def _session(verdict: CertificateValidation | None, minute: int) -> ScanResult:
    """Vary the peer result independently from the clock, run ID and ephemeral port."""
    session = MailSession.model_validate(
        {
            "utc": _NOW.replace(minute=minute),
            "client_ip": "127.0.0.1",
            "client_port": 50000 + minute,
            "receiver_ip": "127.0.0.1",
            "tls": "TLSv1.3",
            "cipher": "TLS_AES_256_GCM_SHA384",
            "group": "X25519MLKEM768",
            "certificate_validation": verdict,
        }
    )
    local = MailDelivery.model_validate(
        {
            "run_id": f"{minute:032x}",
            "author_domain": _TARGET.host,
            "transport": session,
        }
    )
    return _build_report(_TARGET, EmailReceipt(local=local), _NOW)


def test_peer_validation_disambiguates_encrypted_sessions() -> None:
    """Four possible peer states on the same negotiated parameters must stay distinct."""
    keys = []
    for verdict in _CHECKS:
        scan = _session(verdict, 1)
        (finding,) = scan.findings
        assert finding.certificate_validation == verdict
        first = _keys(scan, "email.smtp.session")
        assert first == _keys(_session(verdict, 2), "email.smtp.session")
        (record,) = first.values()
        keys.append(record)
    for column in zip(*keys, strict=True):
        assert len(set(column)) == len(_CHECKS)


@pytest.mark.parametrize("examination", ["policy", "unsigned", "unexamined"])
def test_child_assets_distinguish_same_rule_on_one_domain(examination: str) -> None:
    """Changing the order cannot associate a delivery's key with a different policy."""
    policies: tuple[tuple[str, Disposition], ...] = (("a", "reject"), ("b", "none"))
    children = tuple(
        MailDelivery.model_validate(
            {
                "run_id": digit * 32,
                "author_domain": _TARGET.host,
                "policy": MailPolicy(policy_domain=_TARGET.host, dmarc=policy),
                "message_sha256": None if examination == "policy" else digit * 64,
                "dkim": [] if examination == "unsigned" else None,
            }
        )
        for digit, policy in policies
    )
    first = _build_report(_TARGET, EmailReceipt(deliveries=children), _NOW)
    second = _build_report(_TARGET, EmailReceipt(deliveries=children[::-1]), _NOW)
    rule = "email.delivery" if examination == "policy" else f"email.dkim.{examination}"
    values = _keys(first, rule)
    assert len(values) == len(children)
    assert values == _keys(second, rule)
    assert len(set(values.values())) == len(children)
    for digest, template, name in values.values():
        assert template == f"{rule}:{digest}"
        assert name.endswith(f"[{digest}]")
    if examination == "policy":
        assert {s.score for s in first.summary.delivery_scores.values()} == {300, 450}
