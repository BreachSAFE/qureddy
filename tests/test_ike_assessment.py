# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Check how a recorded IKE rejection reaches the public assessment."""

from __future__ import annotations

import io
import json
import shutil
import subprocess
from pathlib import Path

import pytest
from scripts.validate_output_bundle import _validate_rich4_text

from qureddy.core.models import Readiness, ScanResult
from qureddy.core.targets import parse_ike_target
from qureddy.core.vocabulary import FailureCategory, IkeExchangeMode, IkeProbeState, ObservationType
from qureddy.output.cbom import render_cbom
from qureddy.output.document import converter_path
from qureddy.output.email_document import visible_html_text
from qureddy.output.html import render_html
from qureddy.output.jsonl_summary import summary_record
from qureddy.output.nuclei_jsonl import nuclei_event
from qureddy.output.pdf import render_pdf
from qureddy.output.rich4 import render_rich4
from qureddy.scanners.common.posture import build_interpretation
from qureddy.scanners.ike.adapter import IkeScanAdapter
from qureddy.scanners.ike.scanner import IKEScanner
from tests.test_ike_scanner import _tool

_TITLE = (
    "IKE negotiation failed for IKEv1 Main Mode, IKEv1 Aggressive Mode and IKEv2 from this client."
)
_ACTION = "Compare the client's IKE settings with the approved VPN policy. Correct any mismatch and retry."


@pytest.fixture(scope="module")
def rejected(tmp_path_factory: pytest.TempPathFactory) -> ScanResult:
    reply = "vpn\tNotify message 14 (NO-PROPOSAL-CHOSEN)\nEnding ike-scan: 0 returned handshake; 1 returned notify"
    adapter = IkeScanAdapter(_tool(tmp_path_factory.mktemp("ike"), reply))
    return IKEScanner(adapter).scan(parse_ike_target("127.0.0.1"), timeout_seconds=1)


def test_ike_rejection_explains_the_failed_modes_and_next_step(rejected: ScanResult) -> None:
    report = ScanResult.model_validate_json(rejected.model_dump_json())
    assert report.scan.status == "rejected"
    assert report.summary.readiness is Readiness.UNKNOWN
    assert report.summary.quscore is None
    assessment = report.summary.interpretation
    assert assessment is not None
    assert assessment.headline == _TITLE
    assert assessment.recommended_action == _ACTION
    assert assessment.display.evaluation.recommended_action == _ACTION
    assert report.findings[0].remediation == _ACTION
    terminal, cbom = io.StringIO(), io.StringIO()
    render_rich4(report, terminal)
    canonical = report.model_dump(mode="json")
    _validate_rich4_text(terminal.getvalue(), "ike", canonical)
    with pytest.raises(ValueError, match="Recommendation"):
        _validate_rich4_text(terminal.getvalue().replace("Compare", "Ignore"), "ike", canonical)
    render_cbom(report, cbom)
    props = {p["name"]: p["value"] for p in json.loads(cbom.getvalue())["metadata"]["properties"]}
    for text in (_TITLE, _ACTION):
        assert text in " ".join(terminal.getvalue().split())
    assert props["qureddy:scan.reason_codes"] == "ike_all_proposals_rejected"
    assert props["qureddy:scan.headline"] == _TITLE
    assert props["qureddy:scan.recommended_action"] == _ACTION


def test_ike_exports_preserve_attempts_and_notification_evidence(rejected: ScanResult) -> None:
    """Correlate JSONL and DefectDojo exports with the same three reply records."""
    rows = summary_record(rejected)["ike_probes"]
    replies = [r for r in rows if r["evidence_type"] == "ike.notify"]
    assert {r["ike_exchange_mode"] for r in replies} == {m.value for m in IkeExchangeMode}
    assert {r["ike_notify_code"] for r in replies} == {14}
    (finding,) = rejected.findings
    event = nuclei_event(rejected, finding)
    assert event.info.remediation == _ACTION
    assert event.info.description is not None
    assert all(row["evidence_id"] in event.info.description for row in replies)


@pytest.mark.parametrize("omitted", list(IkeExchangeMode))
def test_two_modes_cannot_supply_a_third(rejected: ScanResult, omitted: IkeExchangeMode) -> None:
    evidence = [e for e in rejected.evidence if e.ike_exchange_mode != omitted]
    assessment = build_interpretation(list(rejected.findings), evidence + evidence, None, "ike")
    assert assessment.headline != _TITLE
    assert "ike_all_proposals_rejected" not in assessment.reason_codes


def test_silence_is_not_a_rejection(tmp_path: Path) -> None:
    adapter = IkeScanAdapter(
        _tool(tmp_path, "Ending ike-scan: 0 returned handshake; 0 returned notify")
    )
    result = IKEScanner(adapter).scan(parse_ike_target("127.0.0.1"), timeout_seconds=1)
    assert result.scan.status == "no_response"
    assert result.summary.interpretation is not None
    assert result.summary.interpretation.headline != _TITLE
    assert result.summary.interpretation.recommended_action != _ACTION


def test_mixed_replies_and_failed_collection_keep_their_scope(rejected: ScanResult) -> None:
    rows = list(rejected.evidence)
    findings = list(rejected.findings)
    mode = next(r for r in rows if r.evidence_type == "ike.mode.rejected")
    reply = next(r for r in rows if r.evidence_type == "ike.notify")
    conflicts = (
        mode.model_copy(
            update={"evidence_type": "ike.mode.responded", "probe_state": IkeProbeState.OFFERED}
        ),
        mode.model_copy(update={"observation_type": ObservationType.NO_RESPONSE}),
        mode.model_copy(update={"asset_id": "another-endpoint"}),
        reply.model_copy(update={"algorithm": "INVALID_KE_PAYLOAD"}),
    )
    for conflict in conflicts:
        assessment = build_interpretation(findings, [*rows, conflict], None, "ike")
        assert "ike_all_proposals_rejected" not in assessment.reason_codes
        assert assessment.headline != _TITLE
    timeout = build_interpretation(findings, rows, FailureCategory.IKE_PROBE_TIMEOUT, "ike")
    assert timeout.headline != _TITLE
    assert timeout.recommended_action != _ACTION


@pytest.mark.skipif(
    not converter_path().is_file() or not shutil.which("pdftotext"),
    reason="requires the bundled report converter and pdftotext",
)
def test_ike_report_shows_the_rejection_and_action(rejected: ScanResult) -> None:
    html, pdf = io.StringIO(), io.BytesIO()
    render_html(rejected, html)
    render_pdf(rejected, pdf)
    extractor = shutil.which("pdftotext")
    assert extractor
    text = subprocess.run(  # noqa: S603 - resolved extractor, fixed arguments, local fixture.
        [extractor, "-raw", "-f", "1", "-l", "1", "-", "-"],
        input=pdf.getvalue(),
        capture_output=True,
        check=True,
        timeout=15,
    ).stdout.decode()
    for body in (visible_html_text(html.getvalue()), text):
        header = " ".join(body.split())
        assert _TITLE in header
        assert _ACTION in header
        assert "Rejected 3 of 3 modes" in header
        assert "Exchange results" in header
        for exchange in ("IKEv1 Main Mode", "IKEv1 Aggressive Mode", "IKEv2"):
            assert f"{exchange} UDP NO" in header
        assert "Ungraded" not in header
        assert "Unknown" not in header
