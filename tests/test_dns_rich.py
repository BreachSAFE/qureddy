# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""DNS inventory uses the shared Rich renderer without empty crypto or policy grids."""

from __future__ import annotations

from io import StringIO
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from qureddy.core.models import Confidence, Evidence, Finding, ObservationType, Readiness, Severity
from qureddy.output.rich4.render import render_rich4
from qureddy.scanners.dns.report import import_dns

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult


def _report() -> ScanResult:
    return import_dns(Path(__file__).parent / "fixtures/dns/snapshot.json")


def _render(result: ScanResult, *, verbosity: int = 0, minimum: Severity | None = None) -> str:
    stream = StringIO()
    render_rich4(result, stream, verbosity=verbosity, min_severity=minimum)
    return stream.getvalue()


@pytest.mark.parametrize("verbosity", [0, 3])
def test_dns_metadata_appears_once_outside_crypto(verbosity: int) -> None:
    """An observed TXT response is a record of availability."""
    report = _report()
    original = report.model_dump_json()
    text = _render(report, verbosity=verbosity)
    assert text.count("DNS observations · qureddy.test") == 1
    assert "nodata" in text
    assert "Reported DNSSEC" in text
    assert "Observed cryptography" not in text
    assert "Findings" not in text
    assert report.model_dump_json() == original


def test_dns_inventory_preserves_assessment_and_provenance() -> None:
    """Keep the collector's scoring explanation and independent DNSSEC coverage."""
    report = _report()
    text = " ".join(_render(report, verbosity=3).split())
    assert "Scan identity" in text
    assert report.target.locator in text
    assert "DNS security assessment" in text
    assert "QuScore 300 (provisional) · DNS policy" in text
    assert "1/7 controls assessed" in text
    assert "Run a live DNS check to verify the signatures and mail routes." in text
    assert "DNSSEC" in text
    assert "not_run" in text
    assert "Traceability" in text
    assert "Run" in text
    assert "RRset SHA-256" in text


def test_dns_mixed_report_keeps_measured_crypto_only() -> None:
    """A synthetic linked algorithm exercises the mixed report before a validator exists."""
    report = _report()
    item = Evidence(
        id="record-signature",
        asset_id=report.assets[0].id,
        protocol="dns",
        evidence_type="dns.signature",
        observation_type=ObservationType.OBSERVED,
        source="fixture",
        algorithm="Ed25519",
    )
    text = _render(report.model_copy(update={"evidence": (*report.evidence, item)}))
    assert "DNS observations" in text
    assert "Observed cryptography" in text
    assert "Ed25519" in text
    assert "dns-txt" not in text


def test_dns_finding_and_filter_keep_the_real_count() -> None:
    """Preserve the count even when the selected threshold hides the only finding."""
    report = _report()
    finding = Finding(
        id="notice",
        asset_id=report.assets[0].id,
        evidence_ids=(report.evidence[0].id,),
        rule_id="dns.notice",
        finding_type="dns.notice",
        title="Notice",
        description="Saved DNS observation.",
        protocol="dns",
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        readiness=Readiness.UNKNOWN,
    )
    summary = report.summary.model_copy(
        update={"finding_count": 1, "highest_severity": Severity.INFO}
    )
    result = report.model_copy(update={"summary": summary, "findings": (finding,)})
    visible = _render(result, verbosity=3)
    assert "Findings (showing 1 of 1)" in visible
    assert finding.description in visible
    filtered = _render(result, minimum=Severity.HIGH)
    assert "Findings (showing 0 of 1)" in filtered
    assert filtered.count("Findings") == 1
    assert "Notice" not in filtered
