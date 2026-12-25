# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved receipt or message → attributed DKIM findings → one signing contribution."""

from __future__ import annotations

import json
from io import BytesIO
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from qureddy.core.email import DKIMSignature
from qureddy.core.email_signing_score import signature_factors
from qureddy.core.quscore_factors import ScoreCategory
from qureddy.scanners.email.report import import_email

if TYPE_CHECKING:
    from collections.abc import Mapping

    from qureddy.core.models import ScanResult
    from qureddy.core.quscore_factors import ScoreFactor

_DIR = Path(__file__).parent / "fixtures/email"
_MESSAGE = _DIR / "delivery.eml"
_KEY = _DIR / "delivery-key.txt"
_RECEIPT = _DIR / "delivery.json"
_EXPIRES = "2026-12-25T00:00:00Z"


def _receipt(tmp_path: Path, *signatures: Mapping[str, object]) -> ScanResult:
    """Vary only the saved signature facts, retaining the original message and session."""
    data = json.loads(_RECEIPT.read_bytes())
    local = data["local"]
    initial = local.pop("dkim")
    local.update(author_domain=initial["from_domain"], message_sha256=initial["message_sha256"])
    local["dkim"] = [{**initial, **row} for row in signatures]
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return import_email(None, path)


def _factors(scan: ScanResult) -> list[ScoreFactor]:
    return signature_factors(scan.evidence, scan.dkim_by_evidence())


@pytest.mark.parametrize("origin", ["saved", "supplied"])
def test_signing_points_use_one_source(origin: str) -> None:
    """Each factor identifies the signature, including when its context also carries SMTP."""
    scan = (
        import_email(None, _RECEIPT)
        if origin == "saved"
        else import_email(None, _MESSAGE, key_file=_KEY)
    )
    result = _factors(scan)
    assert [(f.category, f.points) for f in result] == [
        (ScoreCategory.SIGNATURE, 20),
        (ScoreCategory.DKIM, 20),
        (ScoreCategory.DKIM, 10),
    ]
    assert {f.source for f in result} == set(scan.dkim_by_evidence())
    assert origin in result[0].factor.lower()
    assert "RSA-2048" in result[0].factor
    assert "From" in result[1].factor
    assert "DMARC" not in result[1].factor
    assert "body" in result[2].factor


def test_header_only_and_changed_body_are_distinct() -> None:
    """A supplied key can establish a failure while a header alone cannot."""
    assert _factors(import_email(None, _MESSAGE)) == []
    raw = _MESSAGE.read_bytes().replace(b"One local delivery", b"Two local deliveries")
    changed = import_email(None, BytesIO(raw), key_file=_KEY)
    (factor,) = _factors(changed)
    assert factor.points == 0
    assert factor.source in changed.dkim_by_evidence()
    assert "supplied" in factor.factor.lower()
    assert "fail" in factor.factor.lower()


def test_only_examined_unsigned_message_gets_zero(tmp_path: Path) -> None:
    """An explicit empty signature list is a known outcome. An omission is unknown."""
    unsigned = _receipt(tmp_path)
    (factor,) = _factors(unsigned)
    assert factor.points == 0
    assert factor.source == unsigned.evidence[0].id
    assert "unsigned" in factor.factor.lower()
    path = tmp_path / "receipt.json"
    raw = json.loads(path.read_bytes())
    del raw["local"]["dkim"]
    path.write_text(json.dumps(raw), encoding="utf-8")
    assert _factors(import_email(None, path)) == []


@pytest.mark.parametrize(
    "change",
    [
        {"verified": None, "reason": "temporary_error", "public_key": None},
        {"verified": None, "reason": "unchecked"},
        {"verified": False, "reason": "no_key", "public_key": None},
        {"expires_at": _EXPIRES},
    ],
)
def test_inconclusive_eligibility_stays_unscored(tmp_path: Path, change: dict[str, object]) -> None:
    """Unknown expiry at verification preserves a saved pass without assigning a zero."""
    scan = _receipt(tmp_path, change)
    assert _factors(scan) == []
    if "expires_at" in change:
        assert [a.verdict for a in scan.dkim_by_evidence().values()] == ["pass"]


@pytest.mark.parametrize(
    ("change", "verdict", "reason"),
    [
        ({"signature_algorithm": "rsa-sha1"}, "pass", "prohibited"),
        ({"verified": False, "reason": "bad_signature"}, "fail", "bad_signature"),
        ({"verified": False, "reason": "revoked", "public_key": None}, "fail", "revoked"),
        ({"expires_at": _EXPIRES, "verified_at": "2026-12-25T00:00:01Z"}, "pass", "expired"),
    ],
)
def test_zero_explains_recorded_outcome(
    tmp_path: Path, change: dict[str, object], verdict: str, reason: str
) -> None:
    """A policy or expiry limitation must preserve the recorded pass."""
    scan = _receipt(tmp_path, change)
    (factor,) = _factors(scan)
    assert factor.source
    assert factor.points == 0
    assert scan.dkim_by_evidence()[factor.source].verdict == verdict
    assert verdict in factor.factor.lower()
    assert reason in factor.factor.lower()


@pytest.mark.parametrize(("bits", "reason"), [(512, "prohibited"), (1024, "below recommendation")])
def test_small_rsa_pass_is_distinct_from_failure(tmp_path: Path, bits: int, reason: str) -> None:
    """Leave the saved verdict intact for both prohibited and below-recommendation keys."""
    key = json.loads(_RECEIPT.read_bytes())["local"]["dkim"]["public_key"]
    scan = _receipt(tmp_path, {"public_key": {**key, "bits": bits}})
    (factor,) = _factors(scan)
    assert factor.points == 0
    assert factor.source in scan.dkim_by_evidence()
    assert "pass" in factor.factor.lower()
    assert reason in factor.factor.lower()
    assert "fail" not in factor.factor.lower()


@pytest.mark.parametrize("limit", [0, 128])
def test_no_body_credit_with_length_limit(tmp_path: Path, limit: int) -> None:
    """Even l=0 is a declared body limit."""
    scan = _receipt(tmp_path, {"body_length_limit": limit, "signed_headers": ["FrOm"]})
    assert [f.points for f in _factors(scan)] == [20, 20]


@pytest.mark.parametrize(
    ("author", "points"),
    [({"body_length_limit": 0}, 40), ({"verified": False, "reason": "bad_signature"}, 30)],
)
def test_delegated_signature_cannot_lend_coverage(
    tmp_path: Path, author: dict[str, object], points: int
) -> None:
    """Choose one signature even when complementary properties would score higher."""
    key = json.loads(_RECEIPT.read_bytes())["local"]["dkim"]["public_key"]
    delegate = {
        "domain": "relay.qureddy.test",
        "from_domain_match": False,
        "signature_sha256": "b" * 64,
        "public_key": {**key, "owner": "delivery._domainkey.relay.qureddy.test"},
    }
    scan = _receipt(tmp_path, author, delegate)
    factors = _factors(scan)
    assert factors == _factors(_receipt(tmp_path, delegate, author))
    assert factors == signature_factors(scan.evidence[::-1], scan.dkim_by_evidence())
    assert sum(f.points for f in factors) == points
    assert len(scan.dkim_by_evidence()) == 2
    (chosen,) = [item for item in scan.evidence if item.id in {f.source for f in factors}]
    assert isinstance(chosen.email, DKIMSignature)
    assert chosen.email.from_domain_match == (points == 40)


def test_equal_signatures_use_stable_tie_break_and_require_attribution(tmp_path: Path) -> None:
    """Repeated eligible signatures cannot inflate the score or borrow evidence."""
    scan = _receipt(tmp_path, {}, {"signature_sha256": "d" * 64})
    assessments = scan.dkim_by_evidence()
    assert len(assessments) == 2
    assert signature_factors(scan.evidence, {}) == []
    factors = _factors(scan)
    assert sum(f.points for f in factors) == 50
    assert factors == signature_factors(scan.evidence[::-1], assessments)
    assert len({f.source for f in factors}) == 1


def test_ed25519_pass_at_expiry_has_only_classical_points(tmp_path: Path) -> None:
    """The recorded verifier instant is inclusive, even for a past expiry."""
    key = json.loads(_RECEIPT.read_bytes())["local"]["dkim"]["public_key"]
    ed25519 = {
        "signature_algorithm": "ed25519-sha256",
        "public_key": {**key, "algorithm": "Ed25519", "bits": 256, "spki_sha256": "b" * 64},
        "verified_at": _EXPIRES,
        "expires_at": _EXPIRES,
    }
    scan = _receipt(tmp_path, ed25519)
    factors = _factors(scan)
    assert [f.points for f in factors] == [20, 20, 10]
    assert "ed25519-sha256" in factors[0].factor


def test_failure_and_pass_on_one_key_do_not_cancel_each_other(tmp_path: Path) -> None:
    """Retain both recorded outcomes while attributing positive factors to the pass."""
    failed = {"verified": False, "reason": "bad_signature", "signature_sha256": "f" * 64}
    scan = _receipt(tmp_path, failed, {})
    assessments = scan.dkim_by_evidence()
    assert sorted(a.verdict for a in assessments.values()) == ["fail", "pass"]
    factors = _factors(scan)
    assert factors == _factors(_receipt(tmp_path, {}, failed))
    assert [f.points for f in factors] == [20, 20, 10]
    assert {f.source for f in factors} == {
        ref for ref, a in assessments.items() if a.verdict == "pass"
    }
    swapped = dict(zip(assessments, reversed(assessments.values()), strict=True))
    assert signature_factors(scan.evidence, swapped) == []
