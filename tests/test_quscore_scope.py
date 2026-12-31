# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Keep the TLS endpoint grade off unsupported scanner output."""

from __future__ import annotations

import io
import json
import shutil
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from qureddy.core.models import Evidence, ObservationType, ScanTarget
from qureddy.core.quscore import QuScoreResult
from qureddy.output.cbom import render_cbom
from qureddy.output.rich4 import render_rich4
from qureddy.scanners.cert.scanner import scan_certificates
from qureddy.scanners.common.posture import build_scan_summary
from tests.output_fixture import _build_result


def test_pqc_readme_certificate_has_one_year_of_validity() -> None:
    """Catch short-lived lab certificates accidentally used for the Docker demo."""
    openssl = shutil.which("openssl")
    assert openssl is not None
    sample = Path(__file__).parent / "fixtures" / "certs" / "ml_dsa_87.pem"
    result = scan_certificates(sample, openssl_path=openssl)
    cert = result.evidence[0].certificate
    assert cert is not None
    assert cert.not_valid_before
    assert cert.not_valid_after
    start = datetime.fromisoformat(cert.not_valid_before)
    expiry = datetime.fromisoformat(cert.not_valid_after)
    assert expiry - start == timedelta(days=365)
    assert "pqc.example.invalid" in cert.subject


@pytest.mark.parametrize(
    ("name", "signatures"),
    [
        # Older X.509 readers print the ML-DSA-87 object identifier verbatim.
        ("ml_dsa_87.pem", ("ML-DSA-87", "2.16.840.1.101.3.4.3.19")),
        ("self_signed.pem", ("sha256WithRSAEncryption",)),
    ],
)
def test_offline_certificate_preserves_signature_without_tls_grade(
    name: str, signatures: tuple[str, ...]
) -> None:
    """Both public PEM fixtures supply certificate evidence without a negotiated session."""
    openssl = shutil.which("openssl")
    assert openssl is not None
    result = scan_certificates(
        Path(__file__).parent / "fixtures" / "certs" / name, openssl_path=openssl
    )
    data = result.model_dump(mode="json")
    issuer = data["evidence"][0]["certificate"]["signature_algorithm"]
    assert issuer in signatures
    score = data["summary"]["quscore"]
    assert score["scope"] == "certificate"
    assert score["method"] == "certificate-v2"
    assert score.keys().isdisjoint({"certificate_max", "certificate_points", "clean_legacy_bonus"})
    assert result.summary.quscore_metadata()["quscore_scope"] == "certificate"
    rich = io.StringIO()
    render_rich4(result, stream=rich)
    assert "Certificate" in rich.getvalue()
    cbom = io.StringIO()
    render_cbom(result, stream=cbom)
    properties = json.loads(cbom.getvalue())["metadata"]["properties"]
    props = {item["name"]: item["value"] for item in properties}
    assert props["qureddy:scan.quscore_scope"] == "certificate"
    assert props["qureddy:scan.quscore_method"] == score["method"]
    assert props["qureddy:scan.quscore_status"] == score["status"]
    if score["score"] is None:
        assert score["status"] == "insufficient"
        assert "qureddy:scan.quscore" not in props
        assert "qureddy:scan.quscore_rating" not in props
    else:
        assert f"{score['score']} ({score['rating']}) · Certificate" in rich.getvalue()
        assert props["qureddy:scan.quscore"] == str(score["score"])
        assert props["qureddy:scan.quscore_rating"] == score["rating"]


@pytest.mark.parametrize(
    ("protocol", "kind", "state"),
    [
        ("ssh", "ssh.kex", ObservationType.OFFERED),
        ("ike", "ike.dh_group", ObservationType.NO_RESPONSE),
        ("eth", "wallet.balance", ObservationType.OBSERVED),
        ("tls", "tls.cert.signature", ObservationType.OBSERVED),
        ("tls", "tls.negotiation", ObservationType.NOT_TESTABLE),
    ],
)
def test_unsupported_or_unavailable_observations_keep_score_absent(
    protocol: str, kind: str, state: ObservationType
) -> None:
    """A supported scanner alone cannot prove that its handshake completed."""
    row = Evidence(
        id="ev1",
        asset_id="asset1",
        protocol=protocol,
        evidence_type=kind,
        observation_type=state,
        source="test",
        algorithm="mlkem768x25519-sha256" if protocol == "ssh" else None,
    )
    target = _build_result().target
    assert isinstance(target, ScanTarget)
    summary = build_scan_summary(target, [], [row], None, protocol=protocol)
    assert summary.quscore is None
    assert "quscore" not in summary.model_dump(mode="json")


def test_observed_tls_connection_remains_scored() -> None:
    """The existing negotiated TLS fixture identifies the measured TLS probe."""
    result = _build_result()
    assert isinstance(result.target, ScanTarget)
    summary = build_scan_summary(result.target, [], list(result.evidence), None, protocol="tls")
    assert isinstance(summary.quscore, QuScoreResult)
    assert summary.quscore_metadata()["quscore_scope"] == "tls_probe"
    assert summary.quscore.model_dump()["scope"] == "tls_probe"
    assert summary.quscore.status == "provisional"
    assert summary.quscore.rating is None
