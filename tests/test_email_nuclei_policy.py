# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved receipt → canonical finding → Nuclei metadata and deduplication key."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from qureddy.output.nuclei_jsonl import NucleiEvent, render_nuclei_jsonl
from qureddy.scanners.email.report import import_email

_RECEIPT = Path(__file__).parent / "fixtures/email/delivery.json"


def _event(path: Path, receipt: dict[str, object], rule: str) -> NucleiEvent:
    """Read the final wire record so a dropped field cannot hide behind model defaults."""
    path.write_text(json.dumps(receipt), encoding="utf-8")
    result = import_email("qureddy.test", path)
    stream = io.StringIO()
    render_nuclei_jsonl(result, stream)
    events = (NucleiEvent.model_validate_json(line) for line in stream.getvalue().splitlines())
    (event,) = (item for item in events if item.template_id.partition(":")[0] == rule)
    return event


@pytest.mark.parametrize(
    ("verified", "reason", "bits", "verdict", "policy"),
    [
        (True, None, 512, "pass", "prohibited"),
        (False, "bad_signature", 2048, "fail", "no_conflict"),
        (None, "temporary_error", None, "temporary_error", "unknown"),
        (None, "unchecked", 1024, "unchecked", "below_recommendation"),
    ],
)
def test_dkim_metadata_keeps_verification_and_policy_separate(
    tmp_path: Path,
    verified: bool | None,
    reason: str | None,
    bits: int | None,
    verdict: str,
    policy: str,
) -> None:
    """A positive verifier result can violate key policy and a failed signature can meet it."""
    receipt = json.loads(_RECEIPT.read_bytes())
    signature = receipt["local"]["dkim"]
    signature.update(verified=verified, reason=reason)
    if bits is None:
        signature["public_key"] = None
    else:
        signature["public_key"]["bits"] = bits
    event = _event(tmp_path / "signature.json", receipt, "email.dkim.signature")
    assert event.meta is not None
    assessment = event.meta["qureddy:dkim"]
    assert assessment["verdict"] == verdict
    assert assessment["policy"] == policy
    assert ("spki_sha256" in assessment) == (bits is not None)
    assert event.template_id == f"email.dkim.signature:{event.meta['qureddy:finding_hash']}"


def test_smtp_template_id_separates_outcomes_across_replays(tmp_path: Path) -> None:
    """Only the shared finding hash distinguishes outcomes without negotiated parameters."""
    receipt = json.loads(_RECEIPT.read_bytes())
    session = receipt["local"]["transport"]
    for field in ("tls", "cipher", "group"):
        del session[field]
    outcomes = ("plaintext", "starttls_failed", "starttls_unavailable", "unknown", "encrypted")
    keys = set()
    for outcome in outcomes:
        session["outcome"] = outcome
        session["utc"] = "2026-12-24T21:53:00Z"
        event = _event(tmp_path / "session.json", receipt, "email.smtp.session")
        assert event.meta is not None
        assert "qureddy:dkim" not in event.meta
        assert event.template_id == f"email.smtp.session:{event.meta['qureddy:finding_hash']}"
        keys.add((event.host, event.matched_at, event.template_id))
        session["utc"] = "2026-12-24T21:55:00Z"
        replay = _event(tmp_path / "replay.json", receipt, "email.smtp.session")
        assert replay.template_id == event.template_id
    assert len(keys) == len(outcomes)


def test_smtp_version_alone_does_not_identify_a_session_finding(tmp_path: Path) -> None:
    """A shared TLS version cannot collapse distinct negotiated groups on one domain."""
    receipt = json.loads(_RECEIPT.read_bytes())
    original = _event(tmp_path / "original.json", receipt, "email.smtp.session")
    receipt["local"]["transport"]["group"] = "X25519"
    changed = _event(tmp_path / "changed.json", receipt, "email.smtp.session")
    assert original.host == changed.host
    assert original.matched_at == changed.matched_at
    assert original.template_id != changed.template_id
    for event in (original, changed):
        assert event.meta is not None
        assert event.template_id == f"email.smtp.session:{event.meta['qureddy:finding_hash']}"
