# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Offline TLS, SSH and mail controls → scoped score metadata in CBOM and Prisma CSV."""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from qureddy.core.models import ScanTarget
from qureddy.core.policy import classify_evidence
from qureddy.output.csv_prisma import PRISMA_COLUMNS
from qureddy.scanners.common.posture import build_scan_summary
from qureddy.scanners.email.report import import_email
from tests._cbom_fixtures import _render
from tests.conformance.harness import official_errors, semantic_errors
from tests.test_email_csv import _rows
from tests.test_quscore_bugs import _tls_scan
from tests.test_quscore_ssh import CLASSICAL
from tests.test_ssh_scanner import _run

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult

_FIXTURES = Path(__file__).parent / "fixtures/email"
_SCORE_TAGS = ("quscore_method", "quscore_scope", "quscore_status")


def _tls_control(signature: str = "ML-DSA-87") -> ScanResult:
    """Classify the selected handshake for the row-based importer."""
    scan = _tls_scan(signature=signature)
    assert isinstance(scan.target, ScanTarget)
    evidence = list(scan.evidence)
    findings = classify_evidence(scan.assets[0], evidence)
    summary = build_scan_summary(scan.target, findings, evidence, None, protocol="tls")
    return scan.model_copy(update={"findings": tuple(findings), "summary": summary})


def _properties(scan: ScanResult) -> list[dict[str, str]]:
    payload = _render(scan)
    assert not official_errors(payload)
    assert not semantic_errors(payload)
    properties: list[dict[str, str]] = payload["metadata"]["properties"]
    return properties


def _score_properties(scan: ScanResult) -> dict[str, str]:
    properties = _properties(scan)
    pairs = [
        (prop["name"].removeprefix("qureddy:scan."), prop["value"])
        for prop in properties
        if prop["name"].startswith("qureddy:scan.quscore")
    ]
    assert len(pairs) == len(dict(pairs))
    fields = dict(pairs)
    score = scan.summary.quscore
    if score and score.scope != "dns" and score.factors:
        references = {row.id: f"evidence/{i:04d}" for i, row in enumerate(scan.evidence)}
        expected = [
            factor.model_dump(mode="json")
            | {"source": references[factor.source] if factor.source else None}
            for factor in score.factors
        ]
        assert json.loads(fields.pop("quscore_factors")) == {"factors": expected}
    return fields


def _check_score_columns(row: dict[str, str], score: dict[str, str]) -> None:
    assert row["quscore_score"] == score.get("quscore", "")
    assert row["quscore_rating"] == score.get("quscore_rating", "")
    assert row["quscore_reason"] == score.get("quscore_reason", "")
    _check_score_tags(row["Description"], score)


def _check_score_tags(description: str, score: dict[str, str]) -> None:
    tags = description.rsplit(" [", 1)[1].removesuffix("]").split(" | ")
    expected = [f"{key}:{score[key]}" for key in _SCORE_TAGS if key in score]
    for name in ("smtp_tls_points", "peer_points", "signature_points", "dkim_points"):
        if (key := f"quscore_{name}") in score:
            expected.append(f"{key}:{score[key]}")
    assert [tag for tag in tags if tag.startswith("quscore_")] == expected
    labels = [tag for tag in tags if tag.startswith("QuScore:")]
    assert labels == (
        [f"QuScore:{score['quscore']}/{score['quscore_rating']}"] if "quscore" in score else []
    )


def _check_csv(scan: ScanResult, score: dict[str, str]) -> None:
    rows = _rows(scan)
    assert len(PRISMA_COLUMNS) == 140
    assert len(rows) == len(scan.findings)
    assert rows == _rows(scan)
    for row, finding in zip(rows, scan.findings, strict=True):
        if finding.rule_id == "email.postmaster":
            # A receiver aggregate cannot inherit an observed delivery's grade.
            _check_score_columns(
                row,
                {
                    "quscore_method": "email-v2",
                    "quscore_scope": "provider",
                    "quscore_status": "limited",
                    "quscore_reason": "Provider evidence only. No negotiated cryptography inferred.",
                    "quscore": "400",
                    "quscore_rating": "F",
                },
            )
        else:
            _check_score_columns(row, score)
        assert row["Policy Severity"] == finding.severity.value
        assert row["cvss_score"] == (
            str(finding.cvss_score) if finding.cvss_score is not None else ""
        )
        assert row["summary_readiness"] == scan.summary.readiness.value


@pytest.mark.parametrize(
    ("protocol", "number", "rating", "method", "scope"),
    [
        ("tls", "820", "A+", "quscore-tls-v2", "tls_probe"),
        ("ssh", "475", "D", "ssh-offers-v1", "offered"),
    ],
)
def test_controls_retain_their_own_basis(
    protocol: str, number: str, rating: str, method: str, scope: str
) -> None:
    scan = _tls_control() if protocol == "tls" else _run((CLASSICAL,), ("ssh-ed25519",))
    assert scan.findings
    score = _score_properties(scan)
    expected = {
        "quscore": number,
        "quscore_rating": rating,
        "quscore_method": method,
        "quscore_scope": scope,
        "quscore_status": "assessed",
        "quscore_direction": "higher_is_better",
        "quscore_min": "300",
        "quscore_max": "850",
    }
    if protocol == "tls":
        expected.update(
            quscore_raw="820",
            quscore_fallback="Not determined",
            quscore_fallback_status="unknown",
            quscore_highlights="pq_kex,protocol,cipher",
            quscore_issuer="ML-DSA-87",
            quscore_protection="Post-quantum",
            quscore_protocol="TLS 1.3",
        )
    assert score == expected
    _check_csv(scan, score)


def test_limited_score_preserves_number_and_reason() -> None:
    limited = _tls_control(signature="ML-DSA-65")
    score = _score_properties(limited)
    assert score["quscore_status"] == "limited"
    assert "ML-DSA-87" in score["quscore_reason"]
    assert (score["quscore_raw"], score["quscore"], score["quscore_rating"]) == ("795", "749", "B+")
    _check_csv(limited, score)


def _mail_score(scan: ScanResult) -> dict[str, str]:
    score = _score_properties(scan)
    expected = {key: str(value) for key, value in scan.summary.quscore_metadata().items()}
    assert score == expected
    assert score["quscore_method"] == "email-v2"
    assert "No domain grade" in score["quscore_reason"]
    assert score["quscore_status"]
    assert score.keys() >= set(_SCORE_TAGS)
    _check_csv(scan, score)
    return score


@pytest.mark.parametrize(
    ("fixture", "key_file", "scope", "graded"),
    [
        ("delivery.json", None, "delivery", True),
        ("delivery.eml", None, "message", True),
        ("delivery.eml", _FIXTURES / "delivery-key.txt", "message", True),
    ],
)
def test_mail_export_preserves_each_finding_identity(
    fixture: str, key_file: Path | None, scope: str, *, graded: bool
) -> None:
    path = _FIXTURES / fixture
    original = path.read_bytes()
    scan = import_email(None, path, key_file=key_file)
    score = _mail_score(scan)
    assert scan.findings
    assert score["quscore_scope"] == scope
    assert ("quscore" in score) is graded
    assert ("quscore_rating" in score) is graded
    repeated = import_email(None, path, key_file=key_file)
    assert _mail_score(repeated) == score
    assert [row["Policy Name"] for row in _rows(scan)] == [
        row["Policy Name"] for row in _rows(repeated)
    ]
    assert path.read_bytes() == original


def test_provider_only_limit_survives_with_no_csv_findings(tmp_path: Path) -> None:
    path = tmp_path / "empty.json"
    path.write_text(json.dumps({"postmaster": {"domain": "qureddy.test", "daily": []}}))
    scan = import_email(None, path)
    score = _mail_score(scan)
    assert not _rows(scan)
    assert score["quscore_scope"] == "provider"
    assert score["quscore_status"] == "insufficient"
    assert score["quscore_reason"]
    assert {"quscore", "quscore_rating"}.isdisjoint(score)


def _values(scan: ScanResult, field: str) -> list[str]:
    name = f"qureddy:scan.{field}"
    return sorted(prop["value"] for prop in _properties(scan) if prop["name"] == name)


def test_classical_zero_survives_both_exports() -> None:
    scan = _run((CLASSICAL,), ("ssh-ed25519",))
    assert _values(scan, "nist_quantum_security_level") == ["0"]
    assert _values(scan, "nist_quantum_security_level_max") == ["0"]
    assert {row["nist_quantum_security_level_max"] for row in _rows(scan)} == {"0"}


def test_mixed_delivery_does_not_derive_a_verdict_from_inventory(tmp_path: Path) -> None:
    data = json.loads((_FIXTURES / "delivery.json").read_bytes())
    data["postmaster"]["compliance"] = {"ENCRYPTION": "COMPLIANT"}
    path = tmp_path / "mixed.json"
    path.write_text(json.dumps(data))
    scan = import_email(None, path)
    reversed_summary = scan.summary.model_copy(update={"nist_quantum_security_levels": (3, 0)})
    reversed_scan = scan.model_copy(update={"summary": reversed_summary})
    assert _mail_score(scan) == _mail_score(reversed_scan)
    assert {row["rule_id"]: row["quscore_score"] for row in _rows(scan)} == {
        "email.postmaster": "400",
        "email.dkim.signature": "725",
        "email.smtp.session": "725",
    }
    for result in (scan, reversed_scan):
        assert _values(result, "nist_quantum_security_level") == ["0", "3"]
        assert _values(result, "readiness") == ["unknown"]
