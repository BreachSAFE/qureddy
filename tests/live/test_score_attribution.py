# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Challenge QuScore attribution against a fresh loopback CLI report.

    Real two-group negotiation -> change only its support -> reject unchanged grade

One rehashed bundle exercises the CLI gate. Direct checks isolate other attribution
errors so a projection mismatch cannot mask an unsupported score.
"""

from __future__ import annotations

import json
import socket
from pathlib import Path
from shutil import copytree
from typing import Any

import pytest
from scripts.validate_score_attribution import validate_score_attribution

from tests.live.bundle_checks import check_bundle, rehash
from tests.live.test_live_targets import _openssl_path
from tests.live.test_pure_pq_local import run_tls_cli


def _control(bundle: Path) -> dict[str, Any]:
    """Reload the untouched CLI output before each independent negative control."""
    report: dict[str, Any] = json.loads((bundle / "scan.json").read_text(encoding="utf-8"))
    score = report["summary"]["quscore"]
    assert score["rating"] == "A+"
    assert score["pq_groups_accepted"] == ["ML-KEM-1024", "ML-KEM-768"]
    validate_score_attribution(report)
    return report


def _source(report: dict[str, Any], category: str) -> dict[str, Any]:
    """Locate a measured observation by its published factor citation, never list order."""
    factors = report["summary"]["quscore"]["factors"]
    (reference,) = (item["source"] for item in factors if item["category"] == category)
    (source,) = (row for row in report["evidence"] if row["id"] == reference)
    assert isinstance(source, dict)
    return source


def test_rehashed_unsupported_grade(loopback_bundle: Path, tmp_path: Path) -> None:
    """#1463. Preserve every reported grade but remove the cited leaf's eligibility."""
    bundle = copytree(loopback_bundle, tmp_path / "report")
    report = _control(bundle)
    _source(report, "certificate")["certificate"]["certificate_role"] = "ca"
    path = bundle / "scan.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    rehash(path)
    result = check_bundle(bundle)
    assert result.returncode == 1, result.stdout
    assert "observed leaf" in result.stderr, result.stderr


def test_handshake_cannot_replace_certificate(loopback_bundle: Path) -> None:
    """#1450. A matching handshake signature cannot make a missing leaf observable."""
    report = _control(loopback_bundle)
    leaf = _source(report, "certificate")
    leaf.update(observation_type="not_testable", certificate=None)
    with pytest.raises(ValueError, match="observed leaf"):
        validate_score_attribution(report)


def test_leaf_must_belong_to_scanned_asset(loopback_bundle: Path) -> None:
    """#1450. A genuine signature from a different endpoint cannot supply the credit."""
    report = _control(loopback_bundle)
    _source(report, "certificate")["asset_id"] = None
    with pytest.raises(ValueError, match="scanned endpoint"):
        validate_score_attribution(report)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("cipher_suite", "TLS_AES_128_GCM_SHA256"),
        ("handshake_signature", "ML-DSA-65"),
    ],
)
def test_a_plus_needs_one_qualifying_session(loopback_bundle: Path, field: str, value: str) -> None:
    """#1451. The ML-KEM-768 observation cannot complete the other handshake."""
    report = _control(loopback_bundle)
    winner = _source(report, "pq_kex")["negotiated_group"]
    for row in report["evidence"]:
        if row.get("negotiated_group") == winner:
            row[field] = value
    with pytest.raises(ValueError, match="qualifying TLS negotiation"):
        validate_score_attribution(report)


def test_a_plus_requires_complete_legacy_sweep(loopback_bundle: Path) -> None:
    """#1451. An untested protocol cannot be counted as rejected."""
    report = _control(loopback_bundle)
    report["evidence"] = [
        row for row in report["evidence"] if row.get("protocol_version") != "TLSv1.2"
    ]
    with pytest.raises(ValueError, match="legacy sweep"):
        validate_score_attribution(report)


def test_a_plus_requires_both_certificate_algorithms(loopback_bundle: Path) -> None:
    """#1451. Retain issuer signature while withholding the subject key algorithm."""
    report = _control(loopback_bundle)
    _source(report, "certificate")["certificate"]["public_key_algorithm"] = None
    with pytest.raises(ValueError, match="leaf key"):
        validate_score_attribution(report)


def test_kex_winner_is_order_independent_and_bound(loopback_bundle: Path) -> None:
    """#1452. Reordering preserves the decision. Reattributing points to the weaker group fails."""
    report = _control(loopback_bundle)
    report["evidence"].reverse()
    validate_score_attribution(report)
    winner = _source(report, "pq_kex")
    weaker = next(row for row in report["evidence"] if row.get("negotiated_group") == "MLKEM768")
    winner["id"], weaker["id"] = weaker["id"], winner["id"]
    with pytest.raises(ValueError, match="KEX winner"):
        validate_score_attribution(report)


def test_kex_inventory_excludes_unnegotiated_offers(loopback_bundle: Path) -> None:
    """#1452. An offer cannot back the published inventory of accepted groups."""
    report = _control(loopback_bundle)
    for row in report["evidence"]:
        if row.get("negotiated_group") == "MLKEM768":
            row["observation_type"] = "offered"
    with pytest.raises(ValueError, match="KEX inventory"):
        validate_score_attribution(report)


def test_no_negotiation_stays_unscored(tmp_path: Path) -> None:
    """A reserved, non-listening port must yield an unscored, valid report (#1455)."""
    bundle = tmp_path / "no-session"
    with socket.socket() as endpoint:
        endpoint.bind(("127.0.0.1", 0))
        cli = run_tls_cli(_openssl_path(), endpoint.getsockname()[1], bundle)
    assert cli.returncode == 2, cli.stderr
    report = json.loads((bundle / "scan.json").read_bytes())
    assert report["scan"]["status"] == "target_connect_failed"
    assert "quscore" not in report["summary"]
    rich = (bundle / "scan.rich.txt").read_text(encoding="utf-8")
    assert "Observed cryptography" not in rich
    validation = check_bundle(bundle)
    assert validation.returncode == 0, validation.stderr
