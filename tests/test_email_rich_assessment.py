# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved mail → canonical interpretation and score → plain 80-column Rich4 view."""

from __future__ import annotations

import json
from io import BytesIO, StringIO
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from rich.cells import cell_len

from qureddy.output.rich4 import render_rich4
from qureddy.scanners.email.report import import_email

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult

_DIR = Path(__file__).parent / "fixtures/email"
_RECEIPT = _DIR / "delivery.json"
_MESSAGE = _DIR / "delivery.eml"
_KEY = _DIR / "delivery-key.txt"


def _before_collectors(result: ScanResult, *, verbosity: int = 0) -> str:
    """Read only the decision area. Later evidence tables cannot satisfy these checks."""
    stream = StringIO()
    render_rich4(result, stream, verbosity=verbosity)
    first, marker, _ = stream.getvalue().partition("Collectors")
    assert marker
    assert "\x1b" not in first
    assert max(map(cell_len, first.splitlines())) <= 80
    assert (
        first.index("Scan identity") < first.index("Assessment") < first.index("Key observations")
    )
    return " ".join(first.split())


def _check_decision(result: ScanResult) -> str:
    """Match each upstream fact, preserving values such as zero and negative results."""
    decision = _before_collectors(result)
    summary = result.summary
    interpretation = summary.interpretation
    assert interpretation
    assert interpretation.headline in decision
    assert decision.count(interpretation.recommended_action) == 1
    evaluation = interpretation.display.evaluation
    assert evaluation.hndl_risk in decision
    for fact in evaluation.observed_facts:
        assert fact in decision
    if summary.quscore_reason:
        assert summary.quscore_reason in decision
    if summary.quscore is None or summary.quscore.rating is None:
        assert "base points" not in decision
        assert summary.quscore is not None
        assert summary.quscore.scope in decision.lower()
    else:
        _check_scoped_factors(result, decision)
    return decision


def _check_scoped_factors(result: ScanResult, decision: str) -> None:
    """The assigned points and their evidence must survive the 80-column wrap."""
    score = result.summary.quscore
    assert score
    assert score.rating
    assert decision.index("Key observations") < decision.index("base points")
    grade = f"QuScore {score.score} ({score.rating.value})"
    assert grade in decision
    subject = decision.partition(grade)[2].split("Readiness")[0]
    assert score.scope in subject.lower()
    if reason := result.summary.quscore_reason:
        assert f"Limitation {reason}" in subject
    verbose = _before_collectors(result, verbosity=1)
    details = "".join(verbose.partition("base points")[2].split())
    for factor in score.factors:
        assert f"{factor.points:+d} {factor.factor}" in decision
        if factor.source:
            assert factor.source in details
            assert factor.source not in "".join(decision.split())


def test_saved_delivery_keeps_hop_and_signature_evidence_visible() -> None:
    """The inventory includes both a classical signature and a hybrid exchange."""
    result = import_email(None, _RECEIPT)
    decision = _check_decision(result)
    assert "NIST inventory 0, 3" in decision
    assert "TLSv1.3" in decision
    assert "X25519MLKEM768" in decision
    assert "X25519 (classical) and ML-KEM-768 (post-quantum)" in decision
    assert "TLS_AES_256_GCM_SHA384" in decision
    assert "SMTP peer certificate validation unknown" in decision
    assert "Imported DKIM verifier receipt" in decision
    assert "rsa-sha256" in decision
    assert "RSA-2048" in decision
    assert "Full canonicalized body covered" in decision
    assert "Receiver authentication and disposition are unknown" in decision
    assert "End-to-end message encryption" in decision


@pytest.mark.parametrize(
    ("case", "fact"),
    [
        ("header", "unchecked"),
        ("checked", "Supplied key check passed"),
        ("changed", "Supplied key check failed"),
        ("unsigned", "examined message was unsigned"),
    ],
)
def test_message_assessment_precedes_collectors(case: str, fact: str) -> None:
    """An unchecked header, a failed check and no signature need distinct advice."""
    raw = _MESSAGE.read_bytes()
    if case == "changed":
        raw = raw.replace(b"One local delivery", b"Two local deliveries")
    elif case == "unsigned":
        raw = b"From: sender@qureddy.test\r\n\r\nUnsigned.\r\n"
    key = _KEY if case in {"checked", "changed"} else None
    result = import_email(None, BytesIO(raw), key_file=key)
    decision = _check_decision(result)
    assert fact in decision
    assert "No SMTP session supplied" in decision
    assert "TLS_AES" not in decision


def test_incomplete_session_preserves_limits(tmp_path: Path) -> None:
    """A saved TLS version alone cannot establish a negotiated group."""
    raw = json.loads(_RECEIPT.read_bytes())
    transport = raw["local"]["transport"]
    del transport["cipher"]
    transport["outcome"] = "encrypted"
    path = tmp_path / "partial.json"
    path.write_text(json.dumps(raw))
    decision = _check_decision(import_email(None, path))
    assert "Negotiated group" not in decision
    assert "NIST inventory 0" in decision


@pytest.mark.parametrize(
    ("report", "fact"),
    [
        ({"daily": []}, "No measurements returned"),
        ({"compliance": {"DKIM": "NEEDS_WORK"}}, "Requirement DKIM NEEDS_WORK"),
    ],
)
def test_provider_scope_survives_absent_delivery(
    tmp_path: Path, report: dict[str, object], fact: str
) -> None:
    path = tmp_path / "provider.json"
    path.write_text(json.dumps({"postmaster": {"domain": "qureddy.test", **report}}))
    decision = _check_decision(import_email(None, path))
    assert fact in decision
    assert "Postmaster v2 for qureddy.test" in decision
    assert "Imported DKIM verifier receipt" not in decision


def test_receiver_result_is_separate_from_published_policy(tmp_path: Path) -> None:
    receipt = json.loads(_RECEIPT.read_bytes())
    local = receipt["local"]
    local["policy"].update(
        observed_at=local["transport"]["utc"],
        authserv_id="mx.receiver.test",
        receiver_dmarc="fail",
        receiver_disposition="none",
        receiver_spf="pass",
        spf_domain="qureddy.test",
        spf_identity="mailfrom",
    )
    path = tmp_path / "receiver.json"
    path.write_text(json.dumps(receipt))
    decision = _check_decision(import_email(None, path))
    assert "Published DMARC p=reject" in decision
    assert "DMARC fail, SPF pass and disposition none" in decision


def test_rich_uses_the_upstream_facts_verbatim() -> None:
    """A future canonical fact must appear without a second classifier in Rich."""
    result = import_email(None, _RECEIPT)
    interpretation = result.summary.interpretation
    assert interpretation
    display = interpretation.display
    fact = "Signer observation [saved] from a distinct source."
    evaluation = display.evaluation.model_copy(update={"observed_facts": (fact,)})
    display = display.model_copy(update={"evaluation": evaluation})
    interpretation = interpretation.model_copy(update={"display": display})
    summary = result.summary.model_copy(update={"interpretation": interpretation})
    decision = _before_collectors(result.model_copy(update={"summary": summary}))
    assert decision.count(fact) == 1
    assert "Imported DKIM verifier receipt" not in decision


@pytest.mark.parametrize(
    ("changes", "coverage"),
    [
        ({"verified": False}, "Body coverage unverified (no l= limit)."),
        ({"verified": None, "reason": "unchecked"}, "Body coverage unverified (no l= limit)."),
        ({"body_length_limit": 0}, "No body bytes covered (l=0)."),
        ({"body_length_limit": 12}, "Body coverage limited to 12 canonicalized bytes (l=12)."),
    ],
)
def test_body_limit_agrees_in_the_assessment_and_signature_panel(
    tmp_path: Path, changes: dict[str, object], coverage: str
) -> None:
    receipt = json.loads(_RECEIPT.read_bytes())
    receipt["local"]["dkim"].update(changes)
    path = tmp_path / "body.json"
    path.write_text(json.dumps(receipt))
    result = import_email(None, path)
    stream = StringIO()
    render_rich4(result, stream)
    decision, _, evidence = " ".join(stream.getvalue().split()).partition("Collectors")
    assert coverage in decision
    assert coverage in evidence
    assert "Full canonicalized body" not in stream.getvalue()
