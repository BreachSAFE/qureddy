# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""SSH evidence, score and report contracts for #1503."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from qureddy.cli import app
from qureddy.core.models import FailureCategory, ObservationType, ScanResult
from qureddy.core.ssh_score import score_ssh_offers
from qureddy.scanners.ssh.probe import SSHOffer
from tests.test_ssh_scanner import _run

CLASSICAL = "curve25519-sha256"
HYBRID = "mlkem768x25519-sha256"


@pytest.mark.parametrize(
    ("kex", "expected", "grade"),
    [((CLASSICAL,), 625, "C"), ((HYBRID, CLASSICAL), 700, "B"), ((HYBRID,), 775, "A")],
)
def test_exchange_credit_tracks_best_and_floor(
    kex: tuple[str, ...], expected: int, grade: str
) -> None:
    """The former TLS calculation gave every inventory 330 (F)."""
    result = _run(
        kex, ("ssh-ed25519",), ciphers=("aes128-ctr",), macs=("hmac-sha2-256",), strict_kex=True
    )
    score = result.summary.quscore
    assert score is not None
    assert (score.score, score.rating) == (expected, grade)
    assert score.score == 300 + sum(f.points for f in score.factors)
    assert score.scope == "offered"
    assert score == score_ssh_offers(list(reversed(result.evidence)) * 2, result.findings)


def test_weak_duplicates_and_missing_transport() -> None:
    """Weak finding links to canonical ssh.kex evidence, not duplicated (#1518)."""
    result = _run(("diffie-hellman-group1-sha1", CLASSICAL), ("ssh-ed25519",))
    score = result.summary.quscore
    assert score is not None
    assert [f.points for f in score.factors] == [50, 0, 75, 0, 0]
    # #1518: No separate ssh.kex.weak evidence record should exist.
    assert not any(row.evidence_type == "ssh.kex.weak" for row in result.evidence)
    # The weak finding links to the canonical ssh.kex evidence for the weak algo.
    weak_finding = next(f for f in result.findings if f.finding_type == "ssh.kex.weak")
    weak_kex_evidence = next(
        row
        for row in result.evidence
        if row.evidence_type == "ssh.kex" and row.algorithm == "diffie-hellman-group1-sha1"
    )
    assert weak_kex_evidence.id in weak_finding.evidence_ids
    # The score floor factor links to this same evidence record.
    assert score.factors[1].source == weak_kex_evidence.id
    assert all(f.source is None for f in score.factors[-2:])


@pytest.mark.parametrize(
    "change",
    [
        {"asset_id": "different"},
        {"protocol": "tls"},
        {"failure_category": FailureCategory.TARGET_SCAN_FAILED},
        {"observation_type": ObservationType.INFERRED},
        {"evidence_type": "ssh.other"},
        {"nist_quantum_security_level": None},
    ],
)
def test_require_classified_offers_from_one_server(change: dict[str, object]) -> None:
    """An invalid host key must leave a lone exchange ungraded."""
    result = _run((CLASSICAL,), ("ssh-ed25519",))
    kex = next(row for row in result.evidence if row.evidence_type == "ssh.kex")
    host = next(row for row in result.evidence if row.evidence_type == "ssh.hostkey")
    assert score_ssh_offers([kex, host.model_copy(update=change)], result.findings) is None


SNTRUP_HYBRID = "sntrup761x25519-sha512"


def test_sntrup_hybrid_kex_included_in_score_despite_no_nist_level() -> None:
    """Issue #1516: sntrup761x25519 is PQ hybrid but has no NIST level; it must still be scored."""
    result = _run(
        (SNTRUP_HYBRID, CLASSICAL),
        ("ssh-ed25519",),
        ciphers=("aes128-ctr",),
        macs=("hmac-sha2-256",),
        strict_kex=True,
    )
    score = result.summary.quscore
    assert score is not None
    # #1516: PQ hybrid KEX gets full PQ credit (125) even without a NIST level.
    # Best exchange: 125, Floor: 50 (classical fallback), Host key: 75, Cipher: 100, MAC: 50
    assert score.score == 300 + 125 + 50 + 75 + 100 + 50
    assert score.score == 700
    assert score.rating == "B"
    # Verify the sntrup exchange appears in a factor (not omitted).
    assert any(SNTRUP_HYBRID in f.factor for f in score.factors)


def test_sntrup_only_stays_ungraded() -> None:
    """Issue #1548: PQ hybrid without NIST level alone cannot establish a gradable baseline."""
    result = _run(
        (SNTRUP_HYBRID,),
        ("ssh-ed25519",),
        ciphers=("aes128-ctr",),
        macs=("hmac-sha2-256",),
        strict_kex=True,
    )
    # SNTRUP-only should not be scored - needs at least one exchange with NIST level.
    assert result.summary.quscore is None


@pytest.mark.parametrize(
    "change",
    [
        {"failure_category": FailureCategory.TARGET_SCAN_FAILED},
        {"observation_type": ObservationType.INFERRED},
        {"protocol": "tls"},
        {"algorithm": None},
    ],
)
def test_rejected_exchange_cannot_authorize_an_ungraded_offer(change: dict[str, object]) -> None:
    """Only a usable offer can establish the classified baseline required by #1548."""
    result = _run((SNTRUP_HYBRID, CLASSICAL), ("ssh-ed25519",))
    evidence = [
        row.model_copy(update=change) if row.algorithm == CLASSICAL else row
        for row in result.evidence
    ]
    assert score_ssh_offers(evidence, result.findings) is None


@pytest.mark.parametrize("change", [{"points": 200}, {"source": "other"}, {"points": 0}])
def test_ssh_replay_rejects_altered_contributions(change: dict[str, object]) -> None:
    """Retain the advertised algorithm and its evidence ID when reloading an assessment."""
    result = _run((HYBRID, CLASSICAL), ("ssh-ed25519",))
    payload = result.model_dump(mode="json")
    payload["summary"]["quscore"]["factors"][0].update(change)
    with pytest.raises(ValueError, match="SSH assessment differs"):
        ScanResult.model_validate(payload)


def test_synthetic_unknown_kex_earns_no_credit() -> None:
    """Issue #1548: synthetic names like mlkem9999-test must not earn PQ credit."""
    # Synthetic unknown alone
    result = _run(
        ("mlkem9999-test",),
        ("ssh-ed25519",),
        ciphers=("aes128-ctr",),
        macs=("hmac-sha2-256",),
        strict_kex=True,
    )
    assert result.summary.quscore is None
    # Synthetic unknown + classical = only classical counted
    result2 = _run(
        ("mlkem9999-test", CLASSICAL),
        ("ssh-ed25519",),
        ciphers=("aes128-ctr",),
        macs=("hmac-sha2-256",),
        strict_kex=True,
    )
    score = result2.summary.quscore
    assert score is not None
    assert score.score == 625  # Only classical (50+50+75+100+50)
    assert score.rating == "C"


@pytest.mark.parametrize("kex", [(HYBRID, CLASSICAL), ()])
def test_ssh_bundle_reports_the_same_grade_or_reason(tmp_path: Path, kex: tuple[str, ...]) -> None:
    """Exercise the CLI with only the SSH reader replaced."""
    offer = SSHOffer(
        server_banner="SSH-2.0-test",
        kex_algorithms=kex,
        host_key_algorithms=("ssh-ed25519", "ssh-rsa"),
        ciphers=("aes128-ctr",),
        macs=("hmac-sha2-256",),
        strict_kex=True,
    )
    with patch("qureddy.scanners.ssh.scanner.read_kexinit_offer", return_value=offer):
        run = CliRunner().invoke(
            app, ["scan", "ssh", "test.invalid:22", "--output-dir", str(tmp_path)]
        )
    assert run.exit_code == 0, run.output
    payload = (tmp_path / "scan.json").read_text()
    summary = json.loads(payload)["summary"]
    rich = (tmp_path / "scan.rich.txt").read_text()
    record = json.loads((tmp_path / "scan.jsonl").read_text().splitlines()[-1])
    cbom = json.loads((tmp_path / "scan.cdx.json").read_text())
    props = {item["name"]: item["value"] for item in cbom["metadata"]["properties"]}
    if not kex:
        assert "quscore" not in summary
        assert "quscore" not in record
        assert "qureddy:scan.quscore" not in props
        reason = summary["quscore_reason"]
        assert reason == record["quscore_reason"] == props["qureddy:scan.quscore_reason"]
        assert reason in " ".join(rich.split())
        assert "base points" not in rich
        return
    score = summary["quscore"]
    assert record["quscore"] == score
    assert score["score"] == 625
    assert score["rating"] == "C"
    assert "625 (C) · SSH offers" in rich
    assert "SSH offers · 300 base points" in rich
    assert [f["points"] for f in score["factors"]] == [125, 50, 0, 100, 50]
    restored = ScanResult.model_validate_json(payload)
    assert restored.summary.quscore is not None
    assert restored.summary.quscore.model_dump(mode="json") == score
    evidence = {row.id: row.algorithm for row in restored.evidence}
    for factor in score["factors"]:
        assert factor["factor"] in rich
        assert factor["factor"].endswith(evidence[factor["source"]])
    assert props["qureddy:scan.quscore"] == "625"
    assert props["qureddy:scan.quscore_rating"] == "C"
    assert props["qureddy:scan.quscore_scope"] == "offered"
    assert props["qureddy:scan.quscore_method"] == "ssh-offers-v1"
