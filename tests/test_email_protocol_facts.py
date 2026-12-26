# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved evidence → canonical protocol and signing statements for every projection."""

from __future__ import annotations

import json
from io import StringIO
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from qureddy.output.rich4 import render_rich4
from qureddy.scanners.email.posture_facts import observed_email_facts
from qureddy.scanners.email.report import import_email

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult

_FIXTURES = Path(__file__).parent / "fixtures/email"
_DELIVERY = _FIXTURES / "delivery.json"
_MESSAGE = _FIXTURES / "delivery.eml"


def _receipt(tmp_path: Path, section: str, **changes: object) -> ScanResult:
    data = json.loads(_DELIVERY.read_bytes())
    data["local"][section].update(changes)
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps(data))
    return import_email(None, path)


def _facts(scan: ScanResult) -> str:
    interpretation = scan.summary.interpretation
    assert interpretation is not None
    facts = observed_email_facts(scan)
    assert set(facts) <= set(interpretation.display.evaluation.observed_facts)
    return " ".join(facts)


@pytest.mark.parametrize(
    ("group", "classical", "kem"),
    [
        ("X25519MLKEM768", "X25519", "ML-KEM-768"),
        ("SecP256r1MLKEM768", "SecP256r1", "ML-KEM-768"),
        ("SecP384r1MLKEM1024", "SecP384r1", "ML-KEM-1024"),
    ],
)
def test_components_require_a_registered_group(
    tmp_path: Path, group: str, classical: str, kem: str
) -> None:
    scan = _receipt(tmp_path, "transport", group=group)
    facts = _facts(scan)
    assert "SMTP negotiated TLSv1.3 with cipher TLS_AES_256_GCM_SHA384" in facts
    assert f"Negotiated group {group}" in facts
    assert f"Hybrid components {classical} (classical) and {kem} (post-quantum)" in facts
    assert "SMTP peer certificate validation unknown" in facts


@pytest.mark.parametrize("group", ["X25519", "MLKEM768", "X25519MLKEM768-extra", "vendor", None])
def test_other_groups_do_not_gain_hybrid_components(tmp_path: Path, group: str | None) -> None:
    facts = _facts(_receipt(tmp_path, "transport", group=group))
    assert "Hybrid components" not in facts


@pytest.mark.parametrize(
    ("changes", "observed"),
    [
        ({"tls": None}, "Reported cipher TLS_AES_256_GCM_SHA384"),
        ({"cipher": None}, "Reported version TLSv1.3"),
    ],
)
def test_incomplete_transport_keeps_observations_separate(
    tmp_path: Path, changes: dict[str, None], observed: str
) -> None:
    facts = _facts(_receipt(tmp_path, "transport", outcome="encrypted", **changes))
    assert observed in facts
    assert "SMTP negotiated" not in facts
    assert "Negotiated group" not in facts
    assert "Hybrid components" not in facts


@pytest.mark.parametrize(
    ("limit", "coverage"),
    [
        (None, "Full canonicalized body covered (no l= limit)"),
        (0, "No body bytes covered (l=0)"),
        (128, "Body coverage limited to 128 canonicalized bytes (l=128)"),
    ],
)
def test_pass_keeps_the_declared_body_limit(
    tmp_path: Path, limit: int | None, coverage: str
) -> None:
    facts = _facts(_receipt(tmp_path, "dkim", body_length_limit=limit))
    assert "Classical DKIM rsa-sha256, d=qureddy.test, s=delivery, RSA-2048" in facts
    assert "Imported DKIM verifier receipt" in facts
    assert coverage in facts
    assert "Signer authorization is unknown" in facts


@pytest.mark.parametrize(
    "changes",
    [
        {"verified": False, "reason": "bad_signature"},
        {"verified": None, "reason": "temporary_error", "public_key": None},
        {"signature_algorithm": "rsa-sha1"},
        {"expires_at": "2026-12-25T00:00:00Z", "verified_at": "2026-12-26T00:00:00Z"},
    ],
)
def test_ineligible_signature_cannot_establish_body_coverage(
    tmp_path: Path, changes: dict[str, object]
) -> None:
    facts = _facts(_receipt(tmp_path, "dkim", **changes))
    assert "Body coverage unverified" in facts
    assert "Full canonicalized body covered" not in facts


def test_supplied_key_and_unchecked_header_have_different_scope() -> None:
    header = _facts(import_email(None, _MESSAGE))
    checked = _facts(import_email(None, _MESSAGE, key_file=_FIXTURES / "delivery-key.txt"))
    assert "key size unknown" in header
    assert "Body coverage unverified (no l= limit)" in header
    assert "RSA-2048" in checked
    assert "Full canonicalized body covered" in checked
    assert "Signer authorization is unknown" in checked


def test_missing_link_cannot_grant_a_coverage_claim() -> None:
    unlinked = import_email(None, _DELIVERY).model_copy(update={"findings": ()})
    facts = " ".join(observed_email_facts(unlinked))
    assert "Method and key policy unknown" in facts
    assert "Body coverage unverified" in facts


@pytest.mark.parametrize(
    ("rate", "expected"),
    [
        (0.0, "0%"),
        (0.000003, "0.0003%"),
        (0.12345, "12.345%"),
        (0.9999999, "99.99999%"),
        (1.0, "100%"),
    ],
)
def test_daily_rate_matches_in_assessment_and_provider_table(
    tmp_path: Path, rate: float, expected: str
) -> None:
    """Rates near the endpoints must stay distinct from exact 0% and 100% measurements."""
    row = {"day": "2026-12-20", "kind": "SPAM_RATE", "filter": "", "rate": rate}
    path = tmp_path / "postmaster.json"
    path.write_text(json.dumps({"postmaster": {"domain": "qureddy.test", "daily": [row]}}))
    scan = import_email(None, path)
    assert f"SPAM_RATE measured {expected}." in _facts(scan)
    output = StringIO()
    render_rich4(scan, stream=output)
    rates = [line.split()[-1] for line in output.getvalue().splitlines() if "SPAM_RATE" in line]
    assert rates == [f"{expected}.", expected]
