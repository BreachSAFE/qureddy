# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Replay sanitized strongSwan replies and synthetic notifications absent from the lab."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path

import pytest

from qureddy.core.models import ScanResult
from qureddy.core.protocol_score import ProtocolScore
from qureddy.core.targets import parse_ike_target
from qureddy.core.vocabulary import ObservationType
from qureddy.output.cbom import render_cbom
from qureddy.output.rich4 import render_rich4
from qureddy.scanners.ike import IkeScanAdapter, IKEScanner
from qureddy.scanners.ike.evidence import response_evidence
from qureddy.scanners.ike.parser import parse_ike_scan_output
from qureddy.scanners.ike.types import IKEMode
from tests.test_ike_adapter import _probe, _tool

_SILENT = "Ending ike-scan: 0 returned handshake; 0 returned notify"
_MAIN = (
    "Starting ike-scan 1.9.6 with 1 hosts (fixture)\n"
    "lab\tMain Mode Handshake returned\n\tHDR=(CKY-R=0123456789abcdef)\n"
    "\tSA=(Enc=AES KeyLength=256 Hash=SHA2-256 Group=14:modp2048 "
    "Auth=RSA_Sig LifeType=Seconds LifeDuration=28800)\n"
    "Ending ike-scan: 1 returned handshake; 0 returned notify"
)


def _notification(number: int, label: str) -> str:
    return f"lab\tNotify message {number} ({label})\nEnding ike-scan: 0 returned handshake; 1 returned notify"


def _run(tmp_path: Path, v2: str, *, main: str = _SILENT, fallback: bool = False) -> ScanResult:
    # Exercise the actual adapter and serializers with fixed, local stdout.
    executable = _tool(
        tmp_path,
        f"""
if '--version' in sys.argv:
    print('ike-scan 1.9.6')
elif '--nat-t' in sys.argv or '--aggressive' in sys.argv:
    print({_SILENT!r})
elif '--ikev2' in sys.argv:
    print({v2!r})
else:
    print({main!r})
""",
    )
    result = IKEScanner(IkeScanAdapter(executable), nat_t=fallback).scan(
        parse_ike_target("127.0.0.1"), timeout_seconds=1
    )
    return ScanResult.model_validate_json(result.model_dump_json())


def _properties(result: ScanResult) -> dict[str, str]:
    out = io.StringIO()
    render_cbom(result, out)
    return {p["name"]: p["value"] for p in json.loads(out.getvalue())["metadata"]["properties"]}


@pytest.mark.parametrize(
    ("number", "label", "rule", "status"),
    [
        (14, "NO_PROPOSAL_CHOSEN", "ike.proposal.rejected", "rejected"),
        (17, "INVALID_KE_PAYLOAD", "ike.key_exchange.mismatch", "notified"),
        (17, "NO_PROPOSAL_CHOSEN", "ike.notification", "notified"),
    ],
)
def test_specific_notification(
    tmp_path: Path, number: int, label: str, rule: str, status: str
) -> None:
    scan = _run(tmp_path, _notification(number, label))
    assert scan.scan.status == status
    score = scan.summary.quscore
    assert isinstance(score, ProtocolScore)
    assert (score.method, score.scope) == ("ike-exposure-v2", "ike_exposure")
    assert (score.score, score.rating) == (600, "C")
    assert [f.rule_id for f in scan.findings] == [rule]
    finding = scan.findings[0]
    assert finding.algorithm is None
    (notify,) = (e for e in scan.evidence if e.evidence_type == "ike.notify")
    assert score.factors[0].source == notify.id
    assert scan.quscore_for(finding) == score
    assert notify.algorithm == label
    assert notify.protocol_version is None
    assert finding.evidence_ids == (notify.id,)
    assessment = scan.summary.interpretation
    assert assessment is not None
    assert "unknown" not in assessment.headline.lower()
    assert "Aggressive Mode" not in assessment.headline
    if rule == "ike.proposal.rejected":
        assert "IKEv2" in assessment.headline
        assert "NO_PROPOSAL_CHOSEN" in assessment.display.evaluation.summary
    assert assessment.recommended_action == finding.remediation
    out = io.StringIO()
    render_rich4(scan, out)
    assert assessment.headline in " ".join(out.getvalue().split())
    props = _properties(scan)
    assert props["qureddy:scan.headline"] == assessment.headline
    assert props["qureddy:scan.recommended_action"] == finding.remediation


def test_mixed_notifications_keep_evidence_separate(tmp_path: Path) -> None:
    scan = _run(
        tmp_path, _notification(16390, "COOKIE"), main=_notification(14, "NO-PROPOSAL-CHOSEN")
    )
    assert scan.scan.status == "notified"
    assert isinstance(scan.summary.quscore, ProtocolScore)
    assert scan.summary.quscore.score == 600
    assert len(scan.summary.quscore.factors) == 1
    altered = json.loads(scan.model_dump_json())
    altered["summary"]["quscore"]["factors"][0]["points"] += 1
    with pytest.raises(ValueError, match="IKE exposure assessment differs"):
        ScanResult.model_validate(altered)
    records = {e.id: e for e in scan.evidence}
    assert {
        f.rule_id: [records[key].algorithm for key in f.evidence_ids] for f in scan.findings
    } == {
        "ike.cookie.challenge": ["COOKIE"],
        "ike.proposal.rejected": ["NO-PROPOSAL-CHOSEN"],
    }
    assert scan.summary.interpretation is not None
    assert "ike_all_proposals_rejected" not in scan.summary.interpretation.reason_codes


def test_fallback_keeps_both_attempts_and_the_score_source(tmp_path: Path) -> None:
    scan = _run(tmp_path, _notification(16390, "COOKIE"), main=_MAIN, fallback=True)
    assert scan.scan.status == "completed"
    assert isinstance(scan.summary.quscore, ProtocolScore)
    assert scan.summary.quscore.score == 300
    assert scan.summary.interpretation is not None
    assert "deprecated IKEv1" in scan.summary.interpretation.headline
    (accepted,) = (e for e in scan.evidence if e.evidence_type == "ike.mode.responded")
    finding = next(f for f in scan.findings if f.rule_id == "ike.v1.present")
    assert finding.evidence_ids == (accepted.id,)
    assert all(scan.quscore_for(f) is None for f in scan.findings if f != finding)
    assert scan.summary.quscore.factors[0].source == accepted.id
    cipher = next(e for e in scan.evidence if e.evidence_type == "ike.cipher")
    assert cipher.algorithm == "AES_256"
    assert cipher.observation_type is ObservationType.OFFERED
    props = _properties(scan)
    rows = [e for e in scan.evidence if e.evidence_type.startswith("ike.mode.")]
    assert len(rows) == scan.scan.total_attempts == 6
    assert {
        v for k, v in props.items() if k.startswith("qureddy:ike.") and k.endswith(".evidence_id")
    } == {f"evidence/{i:04d}" for i, e in enumerate(scan.evidence) if e in rows}
    assert props["qureddy:ike.ikev2.udp.1.notification"] == "COOKIE"
    assert props["qureddy:ike.ikev2.udp.1.notify_code"] == "16390"
    assert props["qureddy:ike.ikev2.udp.1.duration_ms"].isdigit()


def _states(text: str, offers: tuple[str, ...], *, truncate: bool = False) -> list[ObservationType]:
    recorded = _probe().model_copy(
        update={
            "stdout_excerpt": text[:60] if truncate else text,
            "stdout_sha256": hashlib.sha256(text.encode()).hexdigest(),
            "ike_main_offers": offers,
        }
    )
    rows = response_evidence(
        parse_ike_scan_output(IKEMode.IKEV1_MAIN, text=text),
        asset_id="local",
        source="fixture",
        probe_result=recorded,
        nat_t=False,
    )
    return [e.observation_type for e in rows if not e.evidence_type.startswith("ike.mode.")]


def test_selection_requires_a_complete_alternative_from_this_attempt() -> None:
    original = "Hash=SHA2-256 Group=14:MODP2048 Enc=AES Auth=RSA_Sig KeyLength=256 LifeType=Seconds LifeDuration=28800"
    wrong_key = original.replace("KeyLength=256", "KeyLength=128")
    wrong_auth = original.replace("RSA_Sig", "PSK")
    for text in (_MAIN, _MAIN.replace("1.9.6", "1.9.5")):
        assert set(_states(text, (original,))) == {ObservationType.NEGOTIATED}
        assert set(_states(text, (wrong_key, wrong_auth))) == {ObservationType.OFFERED}
        assert set(_states(text, (original,), truncate=True)) == {ObservationType.OFFERED}
    for field in (" Auth=PSK", " Extra=1", " Malformed"):
        changed = _MAIN.replace("28800)", f"28800{field})")
        assert set(_states(changed, (original,))) == {ObservationType.OFFERED}
