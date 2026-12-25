# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Offline two-set RSA-SHA256 message → ARC structure → saved key verification.

The fixture was signed with a disposable RSA-2048 key, with an independent
dkimpy.ARC.verify cross-check. Only the public DNS answer and test mail remain.
"""

from __future__ import annotations

from email import policy
from email.parser import BytesHeaderParser
from pathlib import Path

import pytest
from pydantic import ValidationError

from qureddy.core.email_arc import ARCObservation
from qureddy.scanners.email.arc import assess_arc, verify_arc
from qureddy.scanners.email.saved_key import read_key

_DIR = Path(__file__).parent / "fixtures/email"
_RAW = (_DIR / "arc.eml").read_bytes()
_OWNER = "arc._domainkey.qureddy.test"


def _headers(raw: bytes) -> tuple[tuple[str, str], ...]:
    return tuple(BytesHeaderParser(policy=policy.SMTPUTF8).parsebytes(raw).raw_items())


def _inspect(raw: bytes) -> ARCObservation:
    observation = assess_arc(_headers(raw))
    assert observation
    return observation


def test_absent_arc_is_unobserved() -> None:
    assert assess_arc(_headers((_DIR / "delivery.eml").read_bytes())) is None


def test_complete_structure_never_implies_cryptographic_success() -> None:
    arc = _inspect(_RAW)
    assert arc.owners == (_OWNER,)
    assert arc.structure == "complete"
    assert arc.sets == 2
    assert arc.verification == "unchecked"
    assert verify_arc(_RAW, arc, {}).verification == "unchecked"
    assert "sender@" not in arc.model_dump_json()
    assert "dkim=pass" not in arc.model_dump_json()


def test_two_sets_validate_only_with_matching_saved_key() -> None:
    arc = _inspect(_RAW)
    saved = read_key(_DIR / "arc-key.txt")
    result = verify_arc(_RAW, arc, {_OWNER: saved})
    assert result.verification == "pass"
    assert result.reason is None
    other = read_key(_DIR / "delivery-key.txt")
    assert verify_arc(_RAW, arc, {_OWNER: other}).verification != "pass"


@pytest.mark.parametrize(
    ("before", "after"),
    [
        (b"Forwarded mail", b"Edited mail"),
        (b"Subject: Forwarded", b"Subject: Edited"),
        (b"relay.qureddy.test", b"other.qureddy.test"),
    ],
)
def test_changed_body_header_or_authentication_data_fails(before: bytes, after: bytes) -> None:
    raw = _RAW.replace(before, after, 1)
    observed = _inspect(raw)
    assert observed.structure == "complete"
    assert (
        verify_arc(raw, observed, {_OWNER: read_key(_DIR / "arc-key.txt")}).verification == "fail"
    )


@pytest.mark.parametrize(
    ("before", "after"),
    [
        (b"cv=pass", b"cv=fail"),
        (b"cv=pass", b"cv=none"),
        (b"cv=none", b"cv=pass"),
        (b"cv=pass", b"cv=pass; h=from"),
        (b"cv=pass", b"cv=pass; bh=AAAA"),
        (b"i=1;", b"i=0;"),
        (b"i=1;", b"i=51;"),
        (b"i=2;", b"i=3;"),
        (b"i=1;", b"i=1; i=1;"),
        (b"h=from:", b"h=authentication-results:from:"),
        (b"h=from:", b"h=arc-seal:from:"),
        (b"h=from:", b"h=ARC-Message-Signature:from:"),
        (b"h=from:", b"h=Arc-Authentication-Results:from:"),
        (b"h=from:", b"h="),
        (b"s=arc;", b"s=../key;"),
        (b"d=qureddy.test", b"d=private@qureddy.test"),
    ],
)
def test_rfc8617_structure_rejects_bad_sets_and_forbidden_tags(before: bytes, after: bytes) -> None:
    raw = _RAW.replace(before, after)
    arc = _inspect(raw)
    assert arc.structure == "invalid"
    assert arc.verification == "unchecked"
    assert arc.reason
    assert not arc.owners
    assert "private@" not in arc.model_dump_json()


@pytest.mark.parametrize(
    "field", ["ARC-Seal", "ARC-Message-Signature", "ARC-Authentication-Results"]
)
def test_duplicate_or_missing_fields_fail(field: str) -> None:
    headers = list(_headers(_RAW))
    selected = next(row for row in headers if row[0] == field)
    for variant in ([*headers, selected], [row for row in headers if row != selected]):
        arc = assess_arc(variant)
        assert arc is not None
        assert arc.structure == "invalid"
        assert not arc.owners


@pytest.mark.parametrize(
    "changes",
    [
        {"structure": "invalid", "verification": "pass"},
        {"verification": "pass", "reason": "missing_keys"},
        {"verification": "fail", "reason": None},
        {"owners": ("../key",)},
        {"owners": (_OWNER, _OWNER)},
        {"sets": 0},
        {"sets": 51},
    ],
)
def test_arc_observation_rejects_contradictory_or_unsafe_metadata(
    changes: dict[str, object],
) -> None:
    with pytest.raises(ValidationError):
        ARCObservation.model_validate(_inspect(_RAW).model_dump() | changes)


def test_latest_message_and_all_seals_define_key_scope() -> None:
    """An earlier AMS is optional and may have been invalidated by forwarding."""
    raw = _RAW.replace(
        b"i=1; a=rsa-sha256; d=qureddy.test; s=arc; c=",
        b"i=1; a=rsa-sha256; d=early.test; s=other; c=",
    )
    assert _inspect(raw).owners == (_OWNER,)
    raw = raw.replace(
        b"i=1; a=rsa-sha256; d=qureddy.test; s=arc; cv=",
        b"i=1; a=rsa-sha256; d=early.test; s=older; cv=",
    )
    arc = _inspect(raw)
    assert arc.owners == (_OWNER, "older._domainkey.early.test")
    assert verify_arc(raw, arc, {_OWNER: read_key(_DIR / "arc-key.txt")}).reason == "missing_keys"


def test_dkimpy_unsupported_arc_method_stays_unchecked() -> None:
    raw = _RAW.replace(b"a=rsa-sha256", b"a=ed25519-sha256")
    arc = _inspect(raw)
    result = verify_arc(raw, arc, {_OWNER: read_key(_DIR / "arc-key.txt")})
    assert result.reason == "unsupported_method"
    assert result.verification == "unchecked"


def test_ignored_version_and_folded_instance_preserve_structure() -> None:
    raw = _RAW.replace(b"i=1;", b"(first) i (x) =\r\n 01;")
    raw = raw.replace(b"; c=relaxed/relaxed;", b"; v=unused; c=relaxed/relaxed;")
    assert _inspect(raw).structure == "complete"


def test_projection_from_another_message_cannot_be_reused() -> None:
    replacement = (_DIR / "delivery.eml").read_bytes()
    observation = _inspect(_RAW)
    key = read_key(_DIR / "arc-key.txt")
    result = verify_arc(replacement, observation, {_OWNER: key})
    assert result.reason == "source_mismatch"
    assert result.verification == "unchecked"


def test_arc_instance_bound_and_contiguity() -> None:
    """RFC 8617 §5.2 permits 50 complete sets. Preserve the distinction from absence."""
    single_set = _headers(_RAW)[:3]
    fifty = [
        (
            name,
            value.replace("i=2;", f"i={index};").replace(
                "cv=pass", "cv=none" if index == 1 else "cv=pass"
            ),
        )
        for index in range(1, 51)
        for name, value in single_set
    ]
    valid = assess_arc(fifty)
    assert valid is not None
    assert valid.structure == "complete"
    assert valid.sets == 50
    gap = assess_arc(fifty[:3] + fifty[6:])
    assert gap is not None
    assert gap.structure == "invalid"


def test_ams_missing_instance_never_falls_back_to_inner_authentication_tag() -> None:
    raw = _RAW.replace(b"i=2; relay.", b"relay.", 1).replace(b"dkim=pass", b"i=2; dkim=pass", 1)
    assert _inspect(raw).structure == "invalid"


def test_missing_ams_body_canonicalization_length_is_rejected() -> None:
    raw = _RAW.replace(b"h=from:", b"l=20000; h=from:", 1)
    result = verify_arc(raw, _inspect(raw), {_OWNER: read_key(_DIR / "arc-key.txt")})
    assert result.verification == "fail"


def test_arc_verify_does_not_require_optional_older_message_signature_key() -> None:
    """Altering the prior AMS after sealing still invalidates the newest seal."""
    raw = _RAW.replace(
        b"i=1; a=rsa-sha256; d=qureddy.test; s=arc; c=",
        b"i=1; a=rsa-sha256; d=early.test; s=other; c=",
    )
    result = verify_arc(raw, _inspect(raw), {_OWNER: read_key(_DIR / "arc-key.txt")})
    assert result.reason == "signature_failed"


def test_case_insensitive_cv_with_comments_preserves_opaque_signed_bytes() -> None:
    """The cv tag allows RFC 5322 comments and folding on each side of the equals sign."""
    raw = _RAW.replace(b"cv=pass", b"cv (test) =\r\n (authority) PaSs")
    observed = _inspect(raw)
    assert observed.structure == "complete"
    result = verify_arc(raw, observed, {_OWNER: read_key(_DIR / "arc-key.txt")})
    assert result.verification == "fail"


def test_rechecking_a_previously_checked_result_requires_the_same_keys() -> None:
    observed = _inspect(_RAW)
    checked = verify_arc(_RAW, observed, {_OWNER: read_key(_DIR / "arc-key.txt")})
    absent = verify_arc(_RAW, checked, {})
    assert absent.verification == "unchecked"
    assert absent.reason == "missing_keys"


def test_unsupported_digests_do_not_pass_a_saved_key_check() -> None:
    raw = _RAW.replace(b"a=rsa-sha256", b"a=rsa-sha1")
    observed = _inspect(raw)
    result = verify_arc(raw, observed, {_OWNER: read_key(_DIR / "arc-key.txt")})
    assert result.verification == "unchecked"
    assert result.reason == "unsupported_method"
