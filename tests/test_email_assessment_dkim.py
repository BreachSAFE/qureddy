# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""One signature and its own evidence → method eligibility, exact alignment and body scope."""

from __future__ import annotations

import json
from io import BytesIO, StringIO
from pathlib import Path

import pytest
from pydantic import ValidationError

from qureddy.core.email import OFFLINE_DKIM_SOURCE, DKIMSignature, EmailReceipt
from qureddy.core.email_policy import DeliveryContext
from qureddy.core.models import ScanResult, Severity
from qureddy.output.nuclei_jsonl import render_nuclei_jsonl
from qureddy.output.rich4.render import render_rich4
from qureddy.scanners.email import dkim
from qureddy.scanners.email.report import import_email

_DIR = Path(__file__).parent / "fixtures/email"
_MESSAGE = _DIR / "delivery.eml"
_KEY = _DIR / "delivery-key.txt"
_RECEIPT = _DIR / "delivery.json"


def _signature(**changes: object) -> DKIMSignature:
    fields = json.loads(_RECEIPT.read_bytes())["local"]["dkim"]
    return DKIMSignature.model_validate({**fields, **changes})


def _eligibility(scan: ScanResult) -> dkim.SignatureEligibility:
    """Join by evidence ID so a different signature cannot supply its coverage."""
    (finding,) = [f for f in scan.findings if f.dkim]
    assert finding.dkim
    (item,) = [e for e in scan.evidence if e.id in finding.evidence_ids]
    assert isinstance(item.email, DKIMSignature)
    return dkim.signature_eligibility(item.email, finding.dkim)


@pytest.mark.parametrize("failure", ["body", "key"])
def test_failed_check_remains_visible_at_medium(tmp_path: Path, failure: str) -> None:
    """A suitable key size cannot cancel a failed check or establish a cause."""
    raw = _MESSAGE.read_bytes()
    key = _KEY
    if failure == "body":
        raw = raw.replace(b"One local delivery", b"Two local deliveries")
    else:
        # Keep owner and RSA size unchanged while supplying different public key material.
        key = tmp_path / "other.txt"
        key.write_bytes(_KEY.read_bytes().replace(b"z0W0VUrx", b"z0W0VUrw"))
    scan = import_email(None, BytesIO(raw), key_file=key)
    (finding,) = [f for f in scan.findings if f.dkim]
    assert finding.dkim
    assert finding.dkim.verdict == "fail"
    assert finding.dkim.policy == "no_conflict"
    assert "Supplied key check failed" in finding.description
    assert scan.summary.highest_severity == finding.severity == Severity.MEDIUM
    assert not _eligibility(scan).eligible
    text, lines = StringIO(), StringIO()
    render_rich4(scan, text, min_severity=Severity.MEDIUM)
    assert "Findings (showing 1 of 2)" in text.getvalue()
    render_nuclei_jsonl(scan, lines)
    (event,) = [json.loads(s) for s in lines.getvalue().splitlines() if "qureddy:dkim" in s]
    assert event["info"]["severity"] == "medium"
    assert event["meta"]["qureddy:evidence_ids"] == list(finding.evidence_ids)


def test_signature_origin_and_file_stdin_equivalence() -> None:
    """Identical signing evidence may have different sources and trust boundaries."""
    header = import_email(None, _MESSAGE)
    checked = import_email(None, _MESSAGE, key_file=_KEY)
    stdin = import_email(None, BytesIO(_MESSAGE.read_bytes()), key_file=_KEY)
    saved = import_email(None, _RECEIPT)
    assert header.evidence[0].source == "DKIM signature header"
    assert checked.evidence[0].source == stdin.evidence[0].source == OFFLINE_DKIM_SOURCE
    assert saved.evidence[0].source == "Imported DKIM verifier receipt"
    assert not _eligibility(header).eligible
    result = _eligibility(checked)
    assert result == _eligibility(stdin) == _eligibility(saved)
    assert result.eligible
    assert result.aligned
    assert result.full_body
    assert result.expiry == "not_set"


@pytest.mark.parametrize(
    ("verified_at", "expiry", "eligible"),
    [
        ("2020-01-01T02:00:00+01:00", "valid", True),
        ("2020-01-01T01:00:01Z", "expired", False),
        (None, "unknown", False),
    ],
)
def test_expiry_does_not_rewrite_a_saved_pass(
    verified_at: str | None, expiry: str, eligible: bool
) -> None:
    """Evaluate expiry at verification time, independently of the import date."""
    sig = _signature(
        signed_at="2020-01-01T00:00:00Z", expires_at="2020-01-01T01:00:00Z", verified_at=verified_at
    )
    assessment = dkim.assess_signature(sig)
    result = dkim.signature_eligibility(sig, assessment)
    assert assessment.verdict == "pass"
    assert result.expiry == expiry
    assert result.eligible == result.aligned == result.full_body == eligible


@pytest.mark.parametrize(
    "changes",
    [
        {"verified": None, "reason": "temporary_error", "public_key": None},
        {"verified": False, "reason": "bad_signature"},
        {"verified": False, "reason": "no_key", "public_key": None},
        {"signature_algorithm": "rsa-sha1"},
    ],
)
def test_unusable_signature_cannot_establish_alignment_or_body(changes: dict[str, object]) -> None:
    sig = _signature(**changes)
    status = dkim.signature_eligibility(sig, dkim.assess_signature(sig))
    assert not any((status.eligible, status.aligned, status.full_body))


@pytest.mark.parametrize("limit", [0, 128])
def test_body_length_limit_preserves_only_covered_claims(limit: int) -> None:
    sig = _signature(body_length_limit=limit, canonicalization="simple/relaxed")
    result = dkim.signature_eligibility(sig, dkim.assess_signature(sig))
    assert result.eligible
    assert result.aligned
    assert not result.full_body


def test_examination_is_derived_and_cannot_be_injected() -> None:
    raw = json.loads(_RECEIPT.read_bytes())
    raw["local"]["dkim_examination"] = "unsigned"
    with pytest.raises(ValidationError):
        EmailReceipt.model_validate(raw)
    context = next(
        e.email
        for e in import_email(None, _MESSAGE).evidence
        if isinstance(e.email, DeliveryContext)
    )
    assert context.dkim_examination == "signed"


@pytest.mark.parametrize("reverse", [False, True])
def test_delegated_pass_cannot_borrow_alignment_from_failed_signer(
    tmp_path: Path, *, reverse: bool
) -> None:
    """Keep a saved failure visible beside a passing signer and hybrid session."""
    raw = json.loads(_RECEIPT.read_bytes())
    author = raw["local"]["dkim"]
    provider = {
        **author,
        "domain": "delegate.test",
        "from_domain_match": False,
        "signature_sha256": "b" * 64,
        "public_key": {**author["public_key"], "owner": "delivery._domainkey.delegate.test"},
    }
    author.update(verified=False, reason="bad_signature")
    raw["local"]["dkim"] = [provider, author] if reverse else [author, provider]
    path = tmp_path / "mixed.json"
    path.write_text(json.dumps(raw))
    scan = import_email(None, path)
    assert scan.summary.highest_severity == Severity.MEDIUM
    sources = {e.id: e.email for e in scan.evidence}
    by_domain = {}
    for finding in scan.findings:
        if finding.dkim is None:
            continue
        sig = sources[finding.evidence_ids[0]]
        assert isinstance(sig, DKIMSignature)
        by_domain[sig.domain] = dkim.signature_eligibility(sig, finding.dkim)
        assert finding.severity == (Severity.INFO if sig.verified else Severity.MEDIUM)
    assert by_domain["delegate.test"].eligible
    assert by_domain["delegate.test"].full_body
    assert not by_domain["qureddy.test"].eligible
    assert not any(s.aligned for s in by_domain.values())


def test_mismatched_key_cannot_supply_another_key_policy() -> None:
    """A pass reported for a prohibited key cannot use the rotated key's assessment."""
    current = _signature()
    assert current.public_key
    weak = _signature(
        public_key={**current.public_key.model_dump(), "bits": 512, "spki_sha256": "b" * 64}
    )
    result = dkim.signature_eligibility(weak, dkim.assess_signature(current))
    assert not result.eligible
