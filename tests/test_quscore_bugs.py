# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Replay the QuScore controls through the scanner summary and published reports."""

from __future__ import annotations

import io

import pytest

from qureddy.core.algorithm_profile import classify_key_exchange
from qureddy.core.certificate import CertificateDetails
from qureddy.core.models import Evidence, ObservationType, ScanResult
from qureddy.core.quscore import QuScoreResult, ScoreCategory, calculate_quscore
from qureddy.output.rich4 import render_rich4
from qureddy.scanners.common.posture import build_scan_summary
from tests._cbom_fixtures import _render
from tests.output_fixture import _build_result


def _leaf(asset: str, signature: str) -> Evidence:
    """Vary the key and signature on the ml_dsa_87.pem projection to isolate #1451."""
    return Evidence(
        id="leaf",
        asset_id=asset,
        source="test",
        evidence_type="tls.cert.signature",
        observation_type=ObservationType.OBSERVED,
        algorithm=signature,
        certificate=CertificateDetails(
            subject="CN=localhost",
            issuer="CN=localhost",
            not_valid_before="2026-12-20T20:34:06+00:00",
            not_valid_after="2026-12-21T20:34:06+00:00",
            serial_number="283D61A1FF3131E5CF5421A4BAC6E01390866501",
            public_key_algorithm=signature,
            signature_algorithm=signature,
            is_self_signed=True,
            is_post_quantum_signature=True,
            certificate_role="leaf",
        ),
    )


def _tls_scan(
    *, group: str = "MLKEM1024", suite: str = "TLS_AES_256_GCM_SHA384", signature: str = "ML-DSA-87"
) -> ScanResult:
    """Reconstruct the #1451 loopback session and its three negative protocol probes."""
    scan = _build_result()
    asset = scan.assets[0].id
    group_profile = classify_key_exchange(group)
    assert group_profile is not None
    session = Evidence(
        id="session",
        asset_id=asset,
        source="test",
        evidence_type="tls.negotiation",
        observation_type=ObservationType.NEGOTIATED,
        protocol_version="TLSv1.3",
        negotiated_group=group,
        nist_quantum_security_level=group_profile.nist_quantum_security_level,
        cipher_suite=suite,
        handshake_signature=signature,
    )
    probes = [
        Evidence(
            id=version,
            asset_id=asset,
            source="test",
            evidence_type="tls.legacy.protocol",
            observation_type=ObservationType.NOT_OFFERED,
            protocol_version=version,
        )
        for version in ("TLSv1", "TLSv1.1", "TLSv1.2")
    ]
    rows = [session, _leaf(asset, signature), *probes]
    summary = build_scan_summary(scan.target, [], rows, None, protocol="tls")
    return scan.model_copy(update={"evidence": tuple(rows), "findings": (), "summary": summary})


def test_full_certificate_evidence_820_control() -> None:
    """#1450 credits the observed leaf exactly once on the same handshake evidence."""
    scan = _tls_scan()
    score = scan.summary.quscore
    assert isinstance(score, QuScoreResult)
    factor = next(f for f in score.factors if f.category == ScoreCategory.CERTIFICATE)
    assert (factor.source, factor.points, score.score, score.rating.value) == (
        "leaf",
        90,
        820,
        "A+",
    )
    rows = [row for row in scan.evidence if row.id != "leaf"]
    missing = build_scan_summary(scan.target, [], rows, None, protocol="tls").quscore
    assert isinstance(missing, QuScoreResult)
    assert (missing.certificate_algorithm, missing.score, missing.rating) == (None, 730, None)
    assert all(f.category != ScoreCategory.CERTIFICATE for f in missing.factors)


def _assert_reports(scan: ScanResult, score: int, grade: str) -> None:
    """Check the published decision in JSON, CBOM and Rich, including capped scores."""
    data = scan.model_dump(mode="json")["summary"]["quscore"]
    assert (data["score"], data["rating"]) == (score, grade)
    props = {p["name"]: p["value"] for p in _render(scan)["metadata"]["properties"]}
    assert props["qureddy:scan.quscore"] == str(score)
    assert props["qureddy:scan.quscore_rating"] == grade
    rich = io.StringIO()
    render_rich4(scan, stream=rich)
    assert f"{score} ({grade}) · Alternate TLS probe" in rich.getvalue()


def test_full_cnsa20_aplus_control() -> None:
    """#1451 requires a full qualifying session and a completed legacy sweep."""
    _assert_reports(_tls_scan(), 820, "A+")


@pytest.mark.parametrize(
    ("changes", "raw", "score", "grade"),
    [
        ({"group": "MLKEM768"}, 770, 770, "A"),
        ({"suite": "TLS_AES_128_GCM_SHA256"}, 785, 785, "A"),
        ({"signature": "ML-DSA-65"}, 795, 749, "B+"),
        ({"group": "SecP384r1MLKEM1024"}, 815, 799, "A"),
    ],
)
def test_ineligible_session_reports_capped_grade(
    changes: dict[str, str], raw: int, score: int, grade: str
) -> None:
    """The four factor values and the eligibility ceiling are separate decisions."""
    scan = _tls_scan(**changes)
    assert scan.summary.quscore is not None
    assert scan.summary.quscore.raw_score == raw
    _assert_reports(scan, score, grade)


def test_disconnected_factors_cannot_prove_an_aplus_session() -> None:
    """A group, protocol, suite and leaf need an attributable transport path."""
    session, leaf, *_ = _tls_scan().evidence
    rows = [
        session.model_copy(update={"id": "group", "protocol_version": None, "cipher_suite": None}),
        session.model_copy(
            update={"id": "protocol", "negotiated_group": None, "cipher_suite": None}
        ),
        session.model_copy(
            update={"id": "cipher", "negotiated_group": None, "protocol_version": None}
        ),
        leaf,
    ]
    assert calculate_quscore(rows) is None


def test_tls_only_evidence_control() -> None:
    """A transport without a leaf has a subtotal and no grade."""
    scan = _build_result()
    empty = build_scan_summary(scan.target, [], [], None, protocol="tls")
    assert empty.quscore is None
    measured = build_scan_summary(scan.target, [], list(scan.evidence), None, protocol="tls")
    assert isinstance(measured.quscore, QuScoreResult)
    assert (measured.quscore.status, measured.quscore.rating) == ("provisional", None)
    assert measured.quscore.raw_score == 300 + sum(f.points for f in measured.quscore.factors)
