# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Message import preserves byte identity without trusting or reprinting the mail."""

from __future__ import annotations

import base64
import hashlib
from io import BytesIO

import pytest

from qureddy.core.errors import TargetParseError
from qureddy.scanners.email.eml import parse_message
from qureddy.scanners.email.report import import_email
from tests._email_score import assert_email_score

# Placeholder byte strings only exercise parsing. They are not verifier test vectors.
_FROM = b'From: "Private Name" <private-sender@QuReddy.test>\r\n'
_BODY = b"\r\nprivate-body\xff\r\nDKIM-Signature: ignored\r\n"
_HASH = base64.b64encode(b"h" * 32)
_HEADER = (
    b"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed; d=Provider.test;\r\n"
    b" s=delivery; t=0; x=1798149233; h=From : to :\r\n\tsubject:from; l=0;\r\n"
    b" bh=" + _HASH + b"; b=c2ln\r\n bmF0dXJl;\r\n"
)


def test_declared_metadata() -> None:
    """Authentication-Results and Received cannot attest to this delivery."""
    raw = (
        b"Authentication-Results: private.test; dkim=pass\r\n"
        b"Received: private.test with TLSv1.3\r\nSubject: private-subject\r\n"
        + _HEADER
        + _FROM
        + _BODY
    )
    receipt = parse_message(raw)
    assert receipt.local
    local = receipt.local
    assert local.transport is local.policy is None
    assert local.author_domain == "qureddy.test"
    (sig,) = local.signatures
    assert sig.domain == "provider.test"
    assert not sig.from_domain_match
    assert sig.selector == "delivery"
    assert sig.signed_headers == ("from", "to", "subject", "from")
    assert sig.canonicalization == "relaxed/simple"
    assert sig.body_length_limit == 0
    assert sig.signed_at
    assert sig.signed_at.timestamp() == 0
    assert sig.expires_at
    assert sig.expires_at.timestamp() == 1798149233
    assert sig.verdict == "unchecked"
    assert sig.verified is sig.public_key is sig.verifier is None
    assert sig.message_sha256 == local.message_sha256 == hashlib.sha256(raw).hexdigest()
    assert sig.signature_sha256 == hashlib.sha256(b"signature").hexdigest()
    saved = receipt.model_dump_json().lower()
    for secret in ("private", "c2ln", _HASH.decode().lower(), "tlsv1.3"):
        assert secret not in saved


def test_multisigned_lf_only() -> None:
    other = _HEADER.replace(b"rsa-sha256", b"ed25519-sha256").replace(b"c2ln", b"abcd")
    other = other.replace(b"c=relaxed;", b"").replace(b"Provider", b"QuReddy")
    local = parse_message((_FROM + _HEADER + other + _BODY).replace(b"\r\n", b"\n")).local
    assert local
    by_method = {s.signature_algorithm: s for s in local.signatures}
    assert set(by_method) == {"ed25519-sha256", "rsa-sha256"}
    assert by_method["ed25519-sha256"].from_domain_match
    assert by_method["ed25519-sha256"].canonicalization == "simple/simple"


def test_unsigned_ignores_embedded_mail() -> None:
    local = parse_message(_FROM + _BODY + _HEADER).local
    assert local
    assert local.dkim == ()


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"From: private\r\n",
        b"From: alice@one.test, bob@two.test\r\n",
        b"From: x@" + b"x" * 4096 + b"\r\n",
        _HEADER,
        _FROM * 2,
        _FROM + b"junk header\r\n" + _HEADER,
        _FROM + b"DKIM-Signature:\r\n",
        _FROM + _HEADER * 33,
        _FROM + _HEADER.replace(b"v=1", b"v=1; v=1"),
        _FROM + _HEADER.replace(b"s=delivery;", b""),
        _FROM + _HEADER.replace(b"Provider.test", b"."),
        _FROM + _HEADER.replace(b"From", b"Date").replace(b"from", b"subject"),
        _FROM + _HEADER.replace(b"t=0", b"t=999999999999"),
        _FROM + _HEADER.replace(b"l=0", b"l=-1"),
        _FROM + _HEADER.replace(b"b=c2ln", b"b=!"),
        _FROM + _HEADER.replace(_HASH, b"abcd"),
        _FROM + _HEADER.replace(b"rsa-sha256", b"unrecognized"),
        _FROM + _HEADER + b"DKIM-Signature: invalid\r\n",
    ],
)
def test_no_silent_downgrade(raw: bytes) -> None:
    with pytest.raises(TargetParseError, match="invalid or unsupported"):
        parse_message(raw + _BODY)


def test_unverified_claim_reaches_shared_inventory() -> None:
    result = import_email(None, BytesIO(_FROM + _HEADER + _BODY))
    assert result.target.host == "qureddy.test"
    assert result.target.original_input == "qureddy.test"
    assert assert_email_score(result, "message", "graded").score == 361
    signature = next(e for e in result.evidence if e.evidence_type == "email.dkim.signature")
    assert signature.source == "DKIM signature header"
    assert signature.key_bits is None
    finding = next(f for f in result.findings if f.dkim)
    assert finding.dkim
    assert finding.dkim.verdict == "unchecked"
    assert finding.dkim.policy == "unknown"
    assert "verification not performed" in finding.description
    assert result.coverage[0].state.value == "partial"
    assert all(c.state.value == "not_run" for c in result.coverage[1:])
