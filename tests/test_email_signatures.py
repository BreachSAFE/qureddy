# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""One message → independent signature results → shared key material where applicable."""

from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from qureddy.cli import app
from qureddy.core.email import DKIMSignature, EmailReceipt
from qureddy.scanners.email.report import import_email
from tests._email_score import DKIM_REFERENCES, assert_email_score
from tests.conformance.harness import official_errors, semantic_errors

_ED25519_REFERENCES = (
    "https://www.rfc-editor.org/rfc/rfc8463.html#section-3",
    *DKIM_REFERENCES,
)
_SAMPLE = Path(__file__).parent / "fixtures/email/delivery.json"


def _two_signatures() -> dict[str, Any]:
    raw = json.loads(_SAMPLE.read_bytes())
    assert isinstance(raw, dict)
    first = raw["local"]["dkim"]
    second = deepcopy(first)
    second.update(selector="other", signature_sha256="b" * 64)
    second["public_key"]["owner"] = "other._domainkey.qureddy.test"
    raw["local"]["dkim"] = [first, second]
    return raw


def _bom(path: Path) -> dict[str, Any]:
    result = CliRunner().invoke(
        app, ["scan", "email", "qureddy.test", "--evidence", str(path), "--format", "cbom"]
    )
    assert result.exit_code == 0, result.output
    bom = json.loads(result.stdout)
    assert isinstance(bom, dict)
    assert not official_errors(bom)
    assert not semantic_errors(bom)
    return bom


def test_shared_key_preserves_both_selectors(tmp_path: Path) -> None:
    raw = _two_signatures()
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps(raw))
    original = import_email("qureddy.test", path)
    raw["local"]["dkim"].reverse()
    path.write_text(json.dumps(raw))
    reordered = import_email("qureddy.test", path)
    assert original.evidence == reordered.evidence
    assert original.findings == reordered.findings
    assert_email_score(original, "delivery", "graded")
    assert original.summary.quscore == reordered.summary.quscore
    assert len({f.finding_hash for f in original.findings}) == 3
    bom = _bom(path)
    assert sum("DKIM" in c["name"] for c in bom["components"]) == 1
    props = bom["metadata"]["properties"]
    assert {json.loads(p["value"])["selector"] for p in props if p["name"].endswith(".dkim")} == {
        "other",
        "delivery",
    }


@pytest.fixture
def dual_signed_receipt(tmp_path: Path) -> Path:
    """Vary saved declarations for RFC 8463 §6 without signing or verifying mail."""
    raw = _two_signatures()
    first, other = raw["local"]["dkim"]
    first.update(verified=False, reason="bad_signature")
    other.update(
        domain="provider.test", from_domain_match=False, signature_algorithm="ed25519-sha256"
    )
    other["public_key"].update(
        algorithm="Ed25519", bits=256, owner="other._domainkey.provider.test", spki_sha256="d" * 64
    )
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps(raw))
    return path


def test_delegated_signer_and_different_methods(dual_signed_receipt: Path) -> None:
    scan = import_email("qureddy.test", dual_signed_receipt)
    claims = [e.email for e in scan.evidence if isinstance(e.email, DKIMSignature)]
    assert {s.domain: s.verified for s in claims} == {"provider.test": True, "qureddy.test": False}
    assert_email_score(scan, "delivery", "graded")
    names = {c["name"] for c in _bom(dual_signed_receipt)["components"]}
    assert {"ed25519-sha256", "rsa-sha256"} <= names


@pytest.mark.parametrize("verified", [True, False])
def test_ed25519_method_policy(dual_signed_receipt: Path, verified: bool) -> None:
    """The 256-bit Ed25519 key has no RSA size policy, even on a failed signature."""
    raw = json.loads(dual_signed_receipt.read_bytes())
    raw["local"]["dkim"][1]["verified"] = verified
    dual_signed_receipt.write_text(json.dumps(raw))
    scan = import_email("qureddy.test", dual_signed_receipt)
    finding = next(f for f in scan.findings if f.algorithm == "ed25519-sha256")
    assert finding.references == _ED25519_REFERENCES
    assert finding.key_size == 256
    assert finding.dkim
    assert finding.dkim.policy == "no_conflict"
    assert "RFC 8463 §4.2" in finding.dkim.explanation
    assert "RFC 8463 §4.2" in finding.description
    assert "RFC 8301" not in finding.description
    assert finding.dkim.verdict == ("pass" if verified else "fail")
    assert_email_score(scan, "delivery", "graded")


def test_ed25519_without_key(dual_signed_receipt: Path) -> None:
    """A missing Ed25519 key must not trigger a reference to the RSA size rules."""
    raw = json.loads(dual_signed_receipt.read_bytes())
    raw["local"]["dkim"][1].update(verified=None, reason="temporary_error", public_key=None)
    dual_signed_receipt.write_text(json.dumps(raw))
    scan = import_email("qureddy.test", dual_signed_receipt)
    finding = next(f for f in scan.findings if f.algorithm == "ed25519-sha256")
    assert finding.references == _ED25519_REFERENCES
    assert finding.key_size is None
    assert finding.dkim
    assert finding.dkim.policy == "unknown"
    assert finding.dkim.verdict == "temporary_error"
    assert "RFC 8463 §3" in finding.description
    assert "Key size unknown" in finding.description
    assert "256-bit" not in finding.description


@pytest.mark.parametrize("invalid", ["different_message", "different_author", "duplicate", "key"])
def test_conflicting_delivery(invalid: str) -> None:
    raw = _two_signatures()
    first, other = raw["local"]["dkim"]
    if invalid == "different_message":
        other["message_sha256"] = "e" * 64
    elif invalid == "different_author":
        other.update(from_domain="other.test", from_domain_match=False)
    elif invalid == "duplicate":
        other["signature_sha256"] = first["signature_sha256"]
    else:
        other["public_key"]["bits"] = 1024
    with pytest.raises(ValidationError):
        EmailReceipt.model_validate(raw)


@pytest.mark.parametrize(
    ("reason", "verified", "verdict"),
    [
        ("revoked", False, "fail"),
        ("no_key", False, "fail"),
        ("temporary_error", None, "temporary_error"),
        ("unchecked", None, "unchecked"),
    ],
)
def test_no_key_observed(tmp_path: Path, reason: str, verified: bool | None, verdict: str) -> None:
    raw = json.loads(_SAMPLE.read_bytes())
    raw["local"]["dkim"].update(verified=verified, public_key=None, reason=reason)
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps(raw))
    scan = import_email("qureddy.test", path)
    assert scan.evidence[0].key_bits is None
    assert scan.findings[0].dkim
    assert scan.findings[0].dkim.verdict == verdict
    assert reason in scan.findings[0].description
    assert all("DKIM" not in c["name"] for c in _bom(path)["components"])


@pytest.mark.parametrize(
    ("verified_at", "comparison"),
    [
        ("2020-01-01T00:59:59Z", "at or before expiration"),
        ("2020-01-01T02:00:00+01:00", "at or before expiration"),
        ("2020-01-01T01:00:01Z", "past expiration"),
        (None, "verification time unknown"),
    ],
)
def test_verification_time_is_evidence(
    tmp_path: Path, verified_at: str | None, comparison: str
) -> None:
    """A saved success survives later import and the verifier's optional expiry policy."""
    raw = json.loads(_SAMPLE.read_bytes())
    raw["local"]["dkim"].update(
        signed_at="2020-01-01T00:00:00Z", expires_at="2020-01-01T01:00:00Z", verified_at=verified_at
    )
    path = tmp_path / "historical.json"
    path.write_text(json.dumps(raw))
    historical = import_email("qureddy.test", path)
    original = import_email("qureddy.test", _SAMPLE)
    assert historical.evidence[0].id != original.evidence[0].id
    finding = historical.findings[0]
    assert finding.finding_hash == original.findings[0].finding_hash
    assert "reported success" in finding.description
    assert comparison in finding.description


def test_expiration_can_precede_key_lookup(tmp_path: Path) -> None:
    """RFC 6376 §6.1.1 permits a verifier to stop before retrieving the public key."""
    raw = json.loads(_SAMPLE.read_bytes())
    raw["local"]["dkim"].update(
        verified=False,
        reason="expired",
        public_key=None,
        expires_at="2026-12-24T22:00:00Z",
        verified_at="2026-12-24T22:01:00Z",
    )
    path = tmp_path / "expired.json"
    path.write_text(json.dumps(raw))
    finding = import_email("qureddy.test", path).findings[0]
    assert finding.dkim
    assert finding.dkim.spki_sha256 is None
    assert finding.dkim.verdict == "fail"
    assert finding.dkim.policy == "unknown"
    assert "failed verification (expired)" in finding.description
    assert "past expiration" in finding.description


def test_unsigned_delivery_without_session(tmp_path: Path) -> None:
    raw = json.loads(_SAMPLE.read_bytes())
    raw["local"].update(
        dkim=[], author_domain="qureddy.test", message_sha256="e" * 64, transport=None
    )
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps(raw))
    result = import_email("qureddy.test", path)
    assert [e.evidence_type for e in result.evidence] == ["email.delivery"]
    assert {f.rule_id for f in result.findings} == {"email.dkim.unsigned", "email.delivery"}
    assert all(f.evidence_ids == (result.evidence[0].id,) for f in result.findings)
    assert result.summary.nist_levels is None
