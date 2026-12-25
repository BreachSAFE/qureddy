# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved SMTP negotiation → attributed factors, independent of endpoint sweep policy."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from qureddy.core.models import AxisStatus, Evidence, FailureCategory, ObservationType, ScanResult
from qureddy.core.quscore import ScoreCategory, ScoreFactor, calculate_quscore
from qureddy.core.quscore_factors import negotiated_factors
from qureddy.scanners.email.report import import_email
from tests.test_quscore_bugs import _leaf, _tls_scan

_RECEIPT = Path(__file__).parent / "fixtures/email/delivery.json"


def _receipt(tmp_path: Path, **changes: str | None) -> ScanResult:
    """Pass changed observations through the real saved receipt and classification path."""
    data = json.loads(_RECEIPT.read_bytes())
    data["local"]["transport"].update(changes)
    path = tmp_path / "delivery.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return import_email("qureddy.test", path)


def _session(tmp_path: Path, **changes: str | None) -> Evidence:
    scan = _receipt(tmp_path, **changes)
    (session,) = [item for item in scan.evidence if item.evidence_type != "email.dkim.signature"]
    return session


def _exchange_factors(row: Evidence) -> list[ScoreFactor]:
    return [f for f in negotiated_factors(row) if f.category == ScoreCategory.PQ_KEX]


def test_saved_session_has_no_endpoint_bonus_or_certificate_credit() -> None:
    """The historical TLS diagnostic includes a sweep bonus even for this single receipt."""
    scan = import_email("qureddy.test", _RECEIPT)
    rows = [item.model_dump(mode="json") for item in scan.evidence]
    control = calculate_quscore(rows)
    assert (control.score, control.rating, control.clean_legacy_bonus) == (705, "B", 30)
    (session,) = [item for item in scan.evidence if item.evidence_type == "tls.negotiation"]
    factors = negotiated_factors(session)
    assert [(f.category, f.points) for f in factors] == [
        (ScoreCategory.PQ_KEX, 125),
        (ScoreCategory.PROTOCOL, 140),
        (ScoreCategory.CIPHER, 110),
    ]
    assert all(isinstance(f, ScoreFactor) and f.source == session.id for f in factors)
    assert negotiated_factors(Evidence.model_validate_json(session.model_dump_json())) == factors


@pytest.mark.parametrize(
    ("group", "level", "points"),
    [("X25519MLKEM768", 3, [125]), ("X25519", 0, [40]), (None, None, [])],
)
def test_classical_group_differs_from_missing(
    tmp_path: Path, group: str | None, level: int | None, points: list[int]
) -> None:
    """An absent negotiation group does not inherit the advertised or expected group."""
    session = _session(tmp_path, group=group)
    assert session.nist_quantum_security_level == level
    factors = negotiated_factors(session.model_copy(update={"expected_group": "MLKEM1024"}))
    assert [f.points for f in factors if f.category == ScoreCategory.PQ_KEX] == points
    assert [f.points for f in factors if f.category != ScoreCategory.PQ_KEX] == [140, 110]


@pytest.mark.parametrize(
    ("group", "canonical", "strength", "points"),
    [
        ("P-256", "secp256r1", 128, [35]),
        ("prime256v1", "secp256r1", 128, [35]),
        ("P-384", "secp384r1", 192, [40]),
        ("P-521", "secp521r1", 256, []),
        ("ffdhe2048", "ffdhe2048", 112, [25]),
        ("ffdhe3072", "ffdhe3072", 128, [30]),
        ("ffdhe4096", "ffdhe4096", None, []),
    ],
)
def test_registered_session_group_keeps_its_classification_and_weight(
    tmp_path: Path, group: str, canonical: str, strength: int | None, points: list[int]
) -> None:
    """An exact TLS name can be classified even if no score weight was assigned."""
    scan = _receipt(tmp_path, group=group)
    (row,) = [e for e in scan.evidence if e.evidence_type == "tls.negotiation"]
    assert row.negotiated_group == group
    assert ("iana", canonical) in {(i.namespace, i.value) for i in row.protocol_identifiers}
    assert [(f.factor, f.points, f.source) for f in _exchange_factors(row)] == [
        (canonical, value, row.id) for value in points
    ]
    assert scan.summary.interpretation
    assert scan.summary.interpretation.axes.key_exchange is AxisStatus.CLASSICAL
    assert (row.nist_quantum_security_level, row.classical_security_level) == (0, strength)


@pytest.mark.parametrize(
    "group",
    ["ffdhe", "ffdhe3072x", "ffdhe9999", "ffdhe-2048", "ff_dhe3072", "prime256", "P-256-custom"],
)
def test_unregistered_group_cannot_inherit_a_classical_measurement(
    tmp_path: Path, group: str
) -> None:
    """Partial and invented labels have no registered group or score."""
    row = _session(tmp_path, group=group)
    assert row.nist_quantum_security_level is row.classical_security_level is None
    assert not _exchange_factors(row)


@pytest.mark.parametrize(
    ("alias", "points"), [("P256", 35), ("P384", 40), ("curve25519", 40), ("ML-KEM-768", 130)]
)
def test_explicit_score_aliases_keep_their_weights(tmp_path: Path, alias: str, points: int) -> None:
    row = _session(tmp_path, group=alias)
    assert [f.points for f in _exchange_factors(row)] == [points]


@pytest.mark.parametrize(
    "outcome", ["unknown", "plaintext", "starttls_unavailable", "starttls_failed", "encrypted"]
)
def test_incomplete_and_failed_connections_have_no_negotiated_factors(
    tmp_path: Path, outcome: str
) -> None:
    """Even a saved encrypted outcome with missing parameters cannot supply a suite."""
    version = "TLSv1.3" if outcome == "encrypted" else None
    session = _session(tmp_path, outcome=outcome, tls=version, cipher=None, group=None)
    assert negotiated_factors(session) == ()


@pytest.mark.parametrize(
    "changes",
    [
        {"failure_category": FailureCategory.TLS_HANDSHAKE_FAILED},
        {"observation_type": ObservationType.OFFERED},
        {"evidence_type": "tls.cert.signature"},
        {"protocol": "ssh"},
        {"cipher_suite": None},
        {"protocol_version": None},
    ],
)
def test_remaining_fields_cannot_promote_a_partial_record(changes: dict[str, object]) -> None:
    """Reject non-negotiated observations even when individual parameter fields survive."""
    row = _tls_scan().evidence[0]
    assert negotiated_factors(row.model_copy(update=changes)) == ()


@pytest.mark.parametrize(
    ("suite", "points"),
    [
        ("TLS_RSA_WITH_3DES_EDE_CBC_SHA", -30),
        ("DES-CBC3-SHA", -30),
        ("RC4-SHA", -50),
        ("ADH-AES128-SHA", -50),
        ("TLS_RSA_WITH_AES_128_CBC_SHA", 50),
        ("AES128-SHA", 50),
    ],
)
def test_session_penalties_remain_signed(tmp_path: Path, suite: str, points: int) -> None:
    """A protocol credit, its penalty and the suite verdict all refer to the same row."""
    row = _session(tmp_path, tls="TLSv1.1", cipher=suite, group=None)
    factors = negotiated_factors(row)
    assert [(f.category, f.points) for f in factors] == [
        (ScoreCategory.PROTOCOL, 30),
        (ScoreCategory.PROTOCOL, -20),
        (ScoreCategory.CIPHER, points),
    ]
    assert all(f.source == row.id for f in factors)


def test_unclassified_names_cannot_earn_substring_credit(tmp_path: Path) -> None:
    """Neither a recognizable suffix nor an unrecognized protocol is sufficient."""
    row = _session(tmp_path, tls="TLSv1.3x", cipher="X_TLS_AES_256_GCM_SHA384", group="X25519x")
    assert negotiated_factors(row) == ()


def test_session_is_independent_of_other_records_and_order() -> None:
    """An unrelated leaf and repeated observations cannot improve the recorded exchange."""
    endpoint = _tls_scan()
    session = endpoint.evidence[0]
    leaf = _leaf("another-asset", "ML-DSA-87")
    assert negotiated_factors(leaf) == ()
    assert calculate_quscore([leaf.model_dump(mode="json")]).certificate_points == 90
    factors = negotiated_factors(session)
    assert [f.points for f in factors] == [180, 140, 110]
    assert all(f.source == session.id for f in factors)
    rows = [item.model_dump(mode="json") for item in (leaf, session, session)]
    control = calculate_quscore([rows[1]])
    assert control == calculate_quscore(rows) == calculate_quscore(rows[::-1])
