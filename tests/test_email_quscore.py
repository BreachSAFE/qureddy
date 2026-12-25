# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Regression controls for #1611 and #1640. A locator never supplies a grade."""

from __future__ import annotations

import json
from io import BytesIO
from pathlib import Path

import pytest

from qureddy.core.models import ScanResult
from qureddy.scanners.email.report import import_email

_MAIL = Path(__file__).parent / "fixtures/email"
_RECEIPT = _MAIL / "delivery.json"
_MESSAGE = _MAIL / "delivery.eml"
_KEY = _MAIL / "delivery-key.txt"


def _saved(tmp_path: Path, **changes: object) -> ScanResult:
    data = json.loads(_RECEIPT.read_bytes())
    data["local"]["transport"].update(changes)
    path = tmp_path / "mail.json"
    path.write_text(json.dumps(data))
    return import_email(None, path)


def _grade(scan: ScanResult) -> dict[str, object]:
    summary = scan.summary
    assert summary.quscore
    assert summary.quscore.method == "email-v2"
    assert summary.readiness.value == "unknown"
    assert all(f.source in {ev.id for ev in scan.evidence} for f in summary.quscore.factors)
    restored = ScanResult.model_validate_json(scan.model_dump_json())
    assert restored.summary.quscore == summary.quscore
    return summary.quscore.model_dump(mode="json")


def test_one_exchange_changes_only_the_tls_contribution(tmp_path: Path) -> None:
    hybrid = _grade(import_email(None, _RECEIPT))
    classical = _grade(_saved(tmp_path, group="X25519"))
    assert (hybrid["score"], hybrid["rating"], hybrid["scope"]) == (725, "B", "delivery")
    assert (classical["score"], classical["rating"]) == (640, "C")
    assert hybrid["smtp_tls_points"] == 375
    assert classical["smtp_tls_points"] == 290
    for row in (hybrid, classical):
        assert row["signature_points"] == 20
        assert row["dkim_points"] == 30
        assert row["peer_points"] is None


def test_checked_message_has_no_assumed_transport() -> None:
    unchecked = _grade(import_email(None, _MESSAGE))
    message = _grade(import_email(None, _MESSAGE, key_file=_KEY))
    piped = _grade(import_email(None, BytesIO(_MESSAGE.read_bytes()), key_file=_KEY))
    assert unchecked["score"] == 361
    assert unchecked["status"] == "limited"
    assert unchecked["signature_points"] is None
    assert piped == message
    assert message["scope"] == "message"
    assert message["smtp_tls_points"] is None
    assert message["score"] == 606


@pytest.mark.parametrize("group", [None, "test-group"])
def test_missing_exchange_does_not_penalize_measured_signature(
    tmp_path: Path, group: str | None
) -> None:
    score = _grade(_saved(tmp_path, group=group))
    assert (score["scope"], score["score"]) == ("message", 606)
    assert score["smtp_tls_points"] is None


def test_certificate_validation_is_neither_a_signing_method_nor_dkim(tmp_path: Path) -> None:
    failed = _grade(_saved(tmp_path, certificate_validation="fail"))
    passed = _grade(_saved(tmp_path, certificate_validation="pass"))
    assert failed["score"] == 599
    assert passed["score"] == 755
    assert (passed["peer_points"], failed["peer_points"]) == (30, 0)
    assert failed["status"] == "adverse"
    for key in ("signature_points", "dkim_points", "smtp_tls_points"):
        assert failed[key] == passed[key]


@pytest.mark.parametrize(
    ("version", "cipher"),
    [
        ("TLSv1.2", "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"),
        ("TLSv1.1", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"),
        ("TLSv1", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"),
    ],
)
def test_adverse_negotiation_keeps_dkim_unchanged(
    tmp_path: Path, version: str, cipher: str
) -> None:
    """RFC 8996 §§4-5 and RFC 9325 §4.1 apply to the hop independently."""
    saved = _saved(tmp_path, group="secp256r1", tls=version, cipher=cipher)
    grade = _grade(saved)
    assert grade["status"] == "adverse"
    assert grade["signature_points"] == 20
    assert saved.summary.interpretation
    assert saved.summary.interpretation.hygiene_status.value == "action_needed"


def test_failed_signature_cannot_grade_a_failed_starttls_attempt(tmp_path: Path) -> None:
    """RFC 3207 §4 and RFC 6376 §6 describe different attempts."""
    receipt = json.loads(_RECEIPT.read_bytes())
    local = receipt["local"]
    local["dkim"]["verified"] = False
    local["transport"].update(tls=None, cipher=None, group=None, outcome="starttls_failed")
    path = tmp_path / "failed.json"
    path.write_text(json.dumps(receipt))
    grade = _grade(import_email(None, path))
    assert grade["scope"] == "message"
    assert grade["status"] == "adverse"
    assert grade["score"] == 300
    assert grade["smtp_tls_points"] is None
    assert grade["signature_points"] == 0


@pytest.mark.parametrize("mutation", ["points", "duplicate", "source", "method"])
def test_replay_rejects_unattributed_or_altered_score(mutation: str) -> None:
    data = import_email(None, _RECEIPT).model_dump(mode="json")
    score = data["summary"]["quscore"]
    first = score["factors"][0]
    if mutation == "points":
        first["points"] += 1
    elif mutation == "duplicate":
        score["factors"].append(first)
    elif mutation == "source":
        first["source"] = "unrelated"
    else:
        score["signature_methods"] = ["rsa-sha1"]
    with pytest.raises(ValueError, match="email score"):
        ScanResult.model_validate(data)


@pytest.mark.parametrize(
    ("version", "cipher", "group", "code"),
    [
        ("TLSv1.2", "TLS_RSA_WITH_AES_128_GCM_SHA256", None, "tls12.static_rsa"),
        ("TLSv1.2", "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "ffdhe2048", "tls12.ffdh"),
        ("TLSv1.2", "TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256", None, "tls12.non_ephemeral_ecdh"),
        ("TLSv1.0", "AES128-SHA", None, "deprecated_protocol_observed"),
        ("TLSv1.2", "DES-CBC3-SHA", None, "weak_classical_algorithm_observed"),
    ],
)
def test_transport_policy_survives_a_message_grade(
    tmp_path: Path, version: str, cipher: str, group: str | None, code: str
) -> None:
    scan = _saved(tmp_path, group=group, tls=version, cipher=cipher)
    assert scan.summary.interpretation
    assert code in scan.summary.interpretation.reason_codes
    assert _grade(scan)["status"] == "adverse"
    assert scan.summary.interpretation.hygiene_status.value == "action_needed"


def test_tls13_ffdhe_does_not_inherit_the_tls12_prohibition(tmp_path: Path) -> None:
    scan = _saved(tmp_path, group="ffdhe2048")
    assert _grade(scan)["status"] == "limited"
    assert scan.summary.interpretation
    assert "tls12.ffdh" not in scan.summary.interpretation.reason_codes
