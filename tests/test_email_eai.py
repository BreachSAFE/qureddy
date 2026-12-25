# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""RFC 8616 §5. UTF-8 message headers → ASCII DKIM names and the original byte digest."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from qureddy.core.errors import TargetParseError
from qureddy.scanners.email.eml import dns_name, parse_message

_MESSAGE = Path(__file__).parent / "fixtures/email/delivery.eml"


def _header_only(signer: str, selector: str, author: str) -> bytes:
    """Use the saved delivery to exercise declared identities without a verifier claim."""
    raw = _MESSAGE.read_bytes()
    raw = raw.replace(b"d=qureddy.test", f"d={signer}".encode())
    raw = raw.replace(b"i=@qureddy.test", f"i=@{signer}".encode())
    raw = raw.replace(b"s=delivery", f"s={selector}".encode())
    return raw.replace(b"sender@qureddy.test", f"名@{author}".encode())


@pytest.mark.parametrize(
    ("signer", "author", "match"),
    [
        ("faß.test", "xn--fa-hia.test", True),
        ("xn--fa-hia.test", "faß.test", True),
        ("faß.test", "fass.test", False),
    ],
)
def test_eai_preserves_signed_bytes_and_idna2008_identity(
    signer: str, author: str, *, match: bool
) -> None:
    """IDNA 2008 keeps ß distinct from ss. Both wire spellings can identify the same domain."""
    raw = _header_only(signer, "münchen.送信", author)
    local = parse_message(raw).local
    assert local
    (sig,) = local.signatures
    assert sig.selector == "xn--mnchen-3ya.xn--vuq367m"
    assert sig.domain == "xn--fa-hia.test"
    assert sig.from_domain_match is match
    assert sig.from_domain == local.author_domain
    assert sig.message_sha256 == local.message_sha256 == hashlib.sha256(raw).hexdigest()
    assert sig.verdict == "unchecked"


def test_unsigned_message_with_unicode_from_uses_ascii_author_scope() -> None:
    """Unsigned internationalized messages use the same From interpretation."""
    raw = "From: 名@bücher.test\r\n\r\n".encode()
    local = parse_message(raw).local
    assert local
    assert local.author_domain == "xn--bcher-kva.test"
    assert local.dkim_examination == "unsigned"


@pytest.mark.parametrize("selector", ["☃", "xn--0", "ü" * 58, ".".join(["a" * 63] * 4)])
def test_invalid_idna_selector_keeps_signature_unusable(selector: str) -> None:
    """Reject invalid U-labels, malformed A-labels and overlong DNS labels or names."""
    with pytest.raises(TargetParseError, match="invalid or unsupported"):
        parse_message(_header_only("faß.test", selector, "faß.test"))


def test_wire_lookup_domain_matches_published_alabel() -> None:
    """The verifier gets bytes from its own parser and compares the same DNS names."""
    assert dns_name("faß.test".encode()) == dns_name(b"XN--FA-HIA.TEST") == "xn--fa-hia.test"


def test_unicode_header_limit_counts_octets() -> None:
    """The bounded From header retains its byte limit after UTF-8 decoding."""
    display = "\r\n ".join(["名" * 256] * 6)
    with pytest.raises(TargetParseError):
        parse_message(f'From: "{display}" <demo@qureddy.test>\r\n\r\n'.encode())
