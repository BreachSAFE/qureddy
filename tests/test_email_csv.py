# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved delivery → Prisma CSV → separate DKIM verdict, policy and SMTP identity."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from qureddy.core.certificate import CertificateDetails, ChainPosition
from qureddy.core.models import Evidence, ObservationType
from qureddy.core.nist_levels import NistLevels
from qureddy.core.quscore import calculate_quscore
from qureddy.output.csv_prisma import render_prisma_csv
from qureddy.scanners.email.report import import_email
from tests.output_fixture import _build_result

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult

_FIXTURES = Path(__file__).parent / "fixtures/email"
_DELIVERY = _FIXTURES / "delivery.json"


def _rows(result: ScanResult) -> list[dict[str, str]]:
    output = io.StringIO()
    render_prisma_csv(result, output)
    output.seek(0)
    reader = csv.DictReader(output)
    assert reader.fieldnames == (_FIXTURES / "prisma-headers.csv").read_text().strip().split(",")
    return list(reader)


@pytest.mark.parametrize(
    ("bits", "verified", "reason", "policy", "verdict"),
    [
        (2048, False, "bad_signature", "no_conflict", "fail"),
        (1024, True, None, "below_recommendation", "pass"),
        (512, True, None, "prohibited", "pass"),
        (None, None, "unchecked", "unknown", "unchecked"),
        (None, None, "temporary_error", "unknown", "temporary_error"),
    ],
)
def test_dkim_csv_description(
    tmp_path: Path,
    bits: int | None,
    verified: bool | None,
    reason: str | None,
    policy: str,
    verdict: str,
) -> None:
    """The Prisma description carries both fields even when the outcomes disagree."""
    raw = json.loads(_DELIVERY.read_bytes())
    sig = raw["local"]["dkim"]
    sig.update(verified=verified, reason=reason)
    if bits is None:
        sig["public_key"] = None
    else:
        sig["public_key"]["bits"] = bits
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps(raw))
    rows = _rows(import_email("qureddy.test", path))
    signature = next(row for row in rows if row["rule_id"] == "email.dkim.signature")
    assert signature["Description"].count(f"DKIM policy {policy}.") == 1
    tags = signature["Description"].rsplit(" [", 1)[1].removesuffix("]").split(" | ")
    assert f"dkim_policy:{policy}" in tags
    assert f"dkim_verdict:{verdict}" in tags
    assert signature["key_bits"] == signature["key_size"] == (str(bits) if bits else "")


def test_smtp_policy_name_includes_finding_identity() -> None:
    """SMTP uses its own finding hash and never inherits the signature's policy."""
    rows = _rows(import_email("qureddy.test", _DELIVERY))
    session = next(row for row in rows if row["rule_id"] == "email.smtp.session")
    assert session["Policy Name"] == f"{session['title']} [{session['finding_hash']}]"
    # The linked delivery includes shared score points, but DKIM outcomes are per signature.
    tags = session["Description"].rsplit(" [", 1)[1].removesuffix("]").split(" | ")
    assert "quscore_dkim_points:30" in tags
    assert not any(tag.startswith("dkim_") for tag in tags)
    assert session["evidence_type"] == "tls.negotiation"
    assert session["key_bits"] == ""


def test_non_mail_csv_keeps_primary_evidence_scope() -> None:
    """For other protocols keep the title and leave missing primary evidence blank."""
    scan = _build_result()
    first, second = scan.findings
    missing = first.model_copy(update={"evidence_ids": ("absent", *first.evidence_ids)})
    rows = _rows(scan.model_copy(update={"findings": (missing, second)}))
    assert [row["Policy Name"] for row in rows] == [first.title, second.title]
    assert rows[0]["evidence_ids"] == "absent ev-hybrid"
    assert rows[0]["evidence_id"] == rows[0]["cipher_suite"] == ""
    assert rows[1]["evidence_id"] == second.evidence_ids[0]
    assert rows[1]["evidence_negotiated_group"] == second.negotiated_group
    assert all("dkim_" not in row["Description"] for row in rows)


def test_csv_keeps_zero_and_false_values_on_scored_tls_scan() -> None:
    """Scan levels repeat, while the score and certificate follow their evidence IDs."""
    scan = _build_result()
    chain = ChainPosition(wire_index=0, display_index=0, root_status="not_observed")
    first, second = scan.evidence
    certificate = CertificateDetails(
        subject="CN=Leaf",
        issuer="CN=Intermediate",
        not_valid_before=None,
        not_valid_after=None,
        serial_number="01",
        signature_algorithm="sha256WithRSAEncryption",
        is_self_signed=False,
        is_post_quantum_signature=False,
        chain=chain,
    )
    first = Evidence(
        id=first.id,
        asset_id=first.asset_id,
        observation_type=ObservationType.OBSERVED,
        evidence_type="tls.cert.signature",
        source="fixture",
        protocol="tls",
        certificate=certificate,
        algorithm=certificate.signature_algorithm,
    )
    score = calculate_quscore([first, second])
    assert score is not None
    summary = scan.summary.model_copy(update={"quscore": score, "nist_levels": NistLevels(floor=0)})
    rows = _rows(scan.model_copy(update={"evidence": (first, second), "summary": summary}))
    assert [row["certificate_chain_wire_index"] for row in rows] == ["0", ""]
    assert [row["certificate_is_self_signed"] for row in rows] == ["false", ""]
    assert all(row["nist_levels_floor"] == "0" for row in rows)
    assert score.path_source == second.id
    assert score.status == "provisional"
    assert [row["quscore_score"] for row in rows] == ["", str(score.score)]
    assert "QuScore:" not in rows[0]["Description"]
    assert f"QuScore:{score.score}" in rows[1]["Description"]
    assert f"QuScore:{score.score}/" not in rows[1]["Description"]
