# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""TLS observations -> scanner summary -> QuScore factors and report provenance."""

from __future__ import annotations

import io

import pytest

from qureddy.core.certificate import CertificateObservation
from qureddy.core.models import Evidence, ObservationType, ScanResult
from qureddy.core.quscore import ScoreCategory, calculate_quscore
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
        certificate_record=CertificateObservation(
            subject="CN=localhost",
            issuer="CN=localhost",
            not_before="Dec 20 20:34:06 2026 GMT",
            not_after="Dec 21 20:34:06 2026 GMT",
            serial="283D61A1FF3131E5CF5421A4BAC6E01390866501",
            public_key_summary=signature,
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
    session = Evidence(
        id="session",
        asset_id=asset,
        source="test",
        evidence_type="tls.negotiation",
        observation_type=ObservationType.NEGOTIATED,
        protocol_version="TLSv1.3",
        negotiated_group=group,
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


def test_full_certificate_evidence_850_control() -> None:
    """#1450 credits the observed leaf exactly once on the same handshake evidence."""
    scan = _tls_scan()
    score = scan.summary.quscore
    assert score is not None
    factor = next(f for f in score.factors if f.category == ScoreCategory.CERTIFICATE)
    assert (factor.source, factor.points, score.score, score.rating.value) == (
        "leaf",
        90,
        850,
        "A+",
    )
    rows = [row for row in scan.evidence if row.id != "leaf"]
    missing = build_scan_summary(scan.target, [], rows, None, protocol="tls").quscore
    assert missing is not None
    assert (missing.certificate_points, missing.score) == (0, 760)


def _assert_reports(scan: ScanResult, score: int, grade: str) -> None:
    """Check the published decision in JSON, CBOM and Rich, including capped scores."""
    data = scan.model_dump(mode="json")["summary"]["quscore"]
    assert (data["score"], data["rating"]) == (score, grade)
    props = {p["name"]: p["value"] for p in _render(scan)["metadata"]["properties"]}
    assert props["qureddy:scan.quscore"] == str(score)
    assert props["qureddy:scan.quscore_rating"] == grade
    rich = io.StringIO()
    render_rich4(scan, stream=rich)
    lines = [line.split() for line in rich.getvalue().splitlines() if "QuScore" in line]
    assert lines == [["QuScore", str(score), f"({grade})"]]


def test_full_cnsa20_aplus_control() -> None:
    """#1451 retains A+ for a complete qualifying session under the QuScore policy."""
    _assert_reports(_tls_scan(), 850, "A+")


@pytest.mark.parametrize(
    ("changes", "raw"),
    [
        ({"group": "MLKEM768"}, 800),
        ({"suite": "TLS_AES_128_GCM_SHA256"}, 815),
        ({"signature": "ML-DSA-65"}, 825),
    ],
)
def test_ineligible_session_reports_capped_grade(changes: dict[str, str], raw: int) -> None:
    """High component totals alone cannot satisfy the policy for A+."""
    scan = _tls_scan(**changes)
    assert scan.summary.quscore is not None
    assert scan.summary.quscore.raw_score == raw
    _assert_reports(scan, 799, "A")


@pytest.mark.parametrize("field", ["signature_algorithm", "cert_signature"])
def test_disconnected_factors_cannot_prove_an_aplus_session(field: str) -> None:
    """Retain the original four flat inputs as a negative control for #1451."""
    score = calculate_quscore(
        [
            {"negotiated_group": "MLKEM1024", "observation_type": "negotiated"},
            {"protocol_version": "TLSv1.3", "observation_type": "negotiated"},
            {"cipher_suite": "TLS_AES_256_GCM_SHA384", "observation_type": "negotiated"},
            {field: "ML-DSA-87"},
        ]
    )
    assert score.certificate_points == 0
    assert (score.raw_score, score.score, score.rating.value) == (760, 760, "A")
    assert any(f.factor == "Leaf certificate signature unavailable" for f in score.factors)


def test_tls_only_evidence_control() -> None:
    """#1454 leaves the grade absent until a measured TLS suite earns the bonus."""
    base = calculate_quscore([])
    assert (base.score, base.clean_legacy_bonus) == (300, 0)
    scan = _build_result()
    empty = build_scan_summary(scan.target, [], [], None, protocol="tls")
    assert "quscore" not in empty.model_dump(mode="json")
    measured = build_scan_summary(scan.target, [], list(scan.evidence), None, protocol="tls")
    assert measured.quscore is not None
    assert measured.quscore.clean_legacy_bonus == 30
