# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""DNS observation → common finding → email action independent of transport (#1948)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING

from qureddy.core.dns import DNSRecord
from qureddy.core.dnssec import DNSSEC_BOGUS_RULE
from qureddy.core.email import EmailReceipt
from qureddy.core.vocabulary import AxisStatus, HygieneStatus, Severity
from qureddy.output.jsonl_summary import summary_record
from qureddy.scanners.common.dns_query import PINNED_SOURCE
from qureddy.scanners.email.publisher import policy_target
from qureddy.scanners.email.report import _build_report

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult


def _report(*, bogus: bool = False, diagnostic: bool = False) -> ScanResult:
    """Exercise the saved evidence boundary. A source name cannot attest to local validation."""
    target = policy_target("mail.test")
    observed = datetime(2026, 1, 1, tzinfo=UTC)
    mx = DNSRecord(
        name=target.host,
        rrtype="MX",
        dnssec="secure",
        observed_at=observed,
        values=("10 mx.mail.test.",),
        source="resolver",
    )
    tlsa = DNSRecord(
        name="_25._tcp.mx.mail.test",
        rrtype="TLSA",
        dnssec="bogus" if bogus else "indeterminate",
        status="error",
        ede_codes=(6,) if diagnostic else (),
        observed_at=observed,
        source=PINNED_SOURCE,
    )
    receipt = EmailReceipt(domain=target.host, dns=(mx, tlsa))
    return _build_report(target, receipt, observed)


def test_reported_bogus_tlsa_precedes_unrelated_session_advice() -> None:
    result = _report(bogus=True)
    (signal,) = (item for item in result.findings if item.rule_id == DNSSEC_BOGUS_RULE)
    assert result.summary.highest_severity is Severity.CRITICAL
    posture = result.summary.interpretation
    assert posture
    assert posture.hygiene_status is HygieneStatus.ACTION_NEEDED
    assert signal.finding_type == f"{DNSSEC_BOGUS_RULE}.reported"
    assert signal.finding_type in posture.reason_codes
    assert signal.title in posture.recommended_action
    assert signal.remediation
    assert signal.remediation in posture.recommended_action
    assert posture.recommended_action == posture.display.evaluation.recommended_action
    assert "SMTP" not in posture.recommended_action
    assert posture.axes.protocol_hygiene is AxisStatus.UNKNOWN
    assert (
        summary_record(result)["interpretation"]["recommended_action"] == posture.recommended_action
    )


def test_diagnostic_retains_attribution_without_claiming_local_validation() -> None:
    result = _report(diagnostic=True)
    posture = result.summary.interpretation
    assert posture
    assert posture.hygiene_status is HygieneStatus.ACTION_NEEDED
    assert f"{DNSSEC_BOGUS_RULE}.reported_ede" in posture.reason_codes
    assert "EDE 6" in posture.recommended_action
    assert "Pinned" not in posture.recommended_action
    assert any(row.dns and row.dns.dnssec == "indeterminate" for row in result.evidence)


def test_incomplete_tlsa_lookup_still_asks_for_coverage() -> None:
    posture = _report().summary.interpretation
    assert posture
    assert posture.hygiene_status is HygieneStatus.UNKNOWN
    assert "email.dane.unassessed" in posture.reason_codes
    assert "TLSA" in posture.recommended_action
