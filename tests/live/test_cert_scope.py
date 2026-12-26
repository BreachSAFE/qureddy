# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""#1448. Compare a live loopback TLS report with a fresh scan of its captured public leaf."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from tests.live.bundle_checks import check_bundle
from tests.live.test_live_targets import _openssl_path
from tests.live.test_pure_pq_local import _scan_groups


def _capture(root: Path, algorithm: str) -> Path:
    """Both exchanges belong to the TLS connection, even when the leaf is post-quantum."""
    bundle = root / "tls"
    try:
        tls = _scan_groups(root, "X25519MLKEM768:X25519", bundle=bundle, key_algorithm=algorithm)
    finally:
        (root / "server.key").unlink(missing_ok=True)
    groups = {
        row["negotiated_group"]
        for row in tls["evidence"]
        if row["evidence_type"] == "tls.negotiation" and row["observation_type"] == "negotiated"
    }
    assert {"X25519MLKEM768", "X25519"} <= groups
    assert tls["summary"]["quscore"]["rating"]
    leaf = bundle / "certificate.pem"
    assert leaf.read_bytes().strip() == (root / "server.crt").read_bytes().strip()
    return leaf


def _scan_cert(source: Path, bundle: Path) -> dict[str, Any]:
    """Run the real CLI and validate every bundle against its canonical certificate facts."""
    cmd = [sys.executable, "-m", "qureddy", "scan", "cert", str(source)]
    cmd.extend(["--openssl", _openssl_path(), "--output-dir", str(bundle)])
    run = subprocess.run(  # noqa: S603 -- current interpreter and local certificate paths.
        cmd, check=False, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60
    )
    assert run.returncode == 0, run.stderr
    report: dict[str, Any] = json.loads((bundle / "scan.json").read_bytes())
    score = report["summary"]["quscore"]
    assert score["scope"] == "certificate"
    assert score["method"] == "certificate-v1"
    assert score["score"] is score["raw_score"] is score["rating"] is None
    axes = report["summary"]["interpretation"]["axes"]
    assert axes["protocol_hygiene"] == axes["key_exchange"] == "not_applicable"
    assert score.keys().isdisjoint(
        {
            "pq_kex_points",
            "protocol_points",
            "cipher_points",
            "clean_legacy_bonus",
            "legacy_penalty",
        }
    )
    validation = check_bundle(bundle)
    assert validation.returncode == 0, validation.stderr
    return report


def _check_leaf(source: Path, bundle: Path, issuer: str, points: int) -> None:
    """The signature factor must cite the same leaf and must never become a TLS grade."""
    report = _scan_cert(source, bundle)
    (leaf,) = report["evidence"]
    score = report["summary"]["quscore"]
    assert score["status"] == "limited"
    assert score["certificate_algorithm"] == leaf["certificate"]["signature_algorithm"] == issuer
    key = "rsaEncryption" if issuer == "sha256WithRSAEncryption" else "ML-DSA-87"
    assert leaf["certificate"]["public_key_algorithm"] == key
    assert (score["certificate_points"], score["certificate_max"]) == (points, 90)
    (factor,) = score["factors"]
    assert (factor["category"], factor["source"], factor["points"]) == (
        "certificate",
        leaf["id"],
        points,
    )
    rich = " ".join((bundle / "scan.rich.txt").read_text(encoding="utf-8").lower().split())
    assert "issuer signature" in rich
    assert f"{points}/90" in rich
    assert "protocol hygiene acceptable" not in rich
    assert "300 base points" not in rich
    assert not re.search(r"\b\d{3} \([abcdf]\+?\)", rich)


@pytest.fixture(scope="module")
def rsa_leaf(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Share one live RSA control with the mixed-certificate check."""
    return _capture(tmp_path_factory.mktemp("rsa-leaf"), "rsa:2048")


def test_ml_dsa_87_leaf_has_signature_credit_without_endpoint_grade(tmp_path: Path) -> None:
    leaf = _capture(tmp_path, "ML-DSA-87")
    _check_leaf(leaf, tmp_path / "cert", "ML-DSA-87", 90)


def test_rsa_leaf_retains_issuer_algorithm(rsa_leaf: Path, tmp_path: Path) -> None:
    _check_leaf(rsa_leaf, tmp_path / "cert", "sha256WithRSAEncryption", 20)


def test_multiple_live_leaves_have_no_single_signature_score(
    loopback_bundle: Path, rsa_leaf: Path, tmp_path: Path
) -> None:
    source = tmp_path / "both.pem"
    source.write_bytes(
        (loopback_bundle / "certificate.pem").read_bytes() + b"\n" + rsa_leaf.read_bytes()
    )
    report = _scan_cert(source, tmp_path / "cert")
    assert len(report["evidence"]) == 2
    score = report["summary"]["quscore"]
    assert score["status"] == "insufficient"
    assert score["certificate_points"] is None
    assert not score["factors"]
