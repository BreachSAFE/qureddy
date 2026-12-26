# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved DNS response or resolver TXT → shared key parser → exact-owner callback.

The parser performs no resolution. The verifier can retrieve only this record.
"""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

import dkim  # type: ignore[import-untyped]
import dns.exception
import dns.flags
import dns.message
import dns.rcode
import dns.rdataclass
import dns.rdatatype
from dkim.asn1 import ASN1FormatError, asn1_parse  # type: ignore[import-untyped]
from dkim.crypto import ASN1_Object  # type: ignore[import-untyped]
from dns.rdtypes.ANY.TXT import TXT

from qureddy.core.email_policy import SigningKey
from qureddy.core.errors import TargetParseError
from qureddy.scanners.email.ed25519 import public_spki

if TYPE_CHECKING:
    from pathlib import Path

_MAX_RESPONSE = 65535
# RFC 6376 §2.10 uses hyphenated-word for extension algorithms, services and flags.
_WORD = re.compile(rb"[A-Za-z](?:[A-Za-z0-9-]*[A-Za-z0-9])?")
_TAG = re.compile(rb"[A-Za-z][A-Za-z0-9_]*")


@dataclass(frozen=True)
class SavedKey:
    """The verifier callback only serves this exact owner and has no resolver fallback."""

    key: SigningKey
    record: bytes
    strict_identity: bool
    spki: bytes

    def lookup(self, name: bytes, *, timeout: int) -> bytes:
        """Accept dkimpy's timeout argument without starting any network operation."""
        del timeout
        if name.lower().removesuffix(b".") != self.key.owner.encode("ascii"):
            raise TargetParseError("DKIM verifier requested a different key")
        return self.record


def _require_complete_response(response: dns.message.Message) -> None:
    """Reject queries, truncated answers and DNS errors before inspecting any records."""
    if (
        not response.flags & dns.flags.QR
        or response.flags & dns.flags.TC
        or response.rcode() != dns.rcode.NOERROR
    ):
        raise ValueError("expected a complete DNS response")


def _answer(response: dns.message.Message) -> tuple[str, bytes]:
    """Require a single TXT record at the exact owner named by the question."""
    _require_complete_response(response)
    (question,) = response.question
    (answer,) = response.answer
    (txt,) = answer
    if (
        question.rdtype != dns.rdatatype.TXT
        or question.name != answer.name
        or question.rdclass != dns.rdataclass.IN
        or answer.rdclass != question.rdclass
        or not isinstance(txt, TXT)
    ):
        raise ValueError("expected one matching TXT answer")
    return answer.name.to_text(omit_final_dot=True).lower(), b"".join(txt.strings)


def _tokens(value: bytes, *, service: bool = False) -> set[bytes]:
    """RFC 6376 §3.6.1 permits folding around the separator, never inside a token."""
    unfolded = re.sub(rb"\r\n(?=[ \t])", b"", value)
    tokens = {part.strip(b" \t") for part in unfolded.split(b":")}
    for token in tokens:
        if service and token == b"*":
            continue
        if not _WORD.fullmatch(token):
            raise ValueError("invalid DKIM key list")
    return tokens


def _key_restrictions(tags: dict[bytes, bytes]) -> bool:
    """Check email and hash eligibility before passing the strict AUID flag to verification."""
    hashes = _tokens(tags.get(b"h", b"sha256"))
    services = _tokens(tags.get(b"s", b"*"), service=True)
    flags = _tokens(tags[b"t"]) if b"t" in tags else set()
    # Unknown flags grant no privilege. Never issue a production result for a testing key.
    if b"sha256" not in hashes or services.isdisjoint({b"email", b"*"}) or b"y" in flags:
        raise ValueError("unsupported key restrictions")
    return b"s" in flags


def _rsa_spki(value: bytes) -> bytes:
    """Accept only a permitted RSA SubjectPublicKeyInfo, never a bare PKCS#1 blob."""
    der = base64.b64decode(b"".join(value.split()), validate=True)
    ((algorithm, key_data),) = asn1_parse(ASN1_Object, der)
    if algorithm[0] != bytes.fromhex("2a864886f70d010101") or key_data[0] != 0:
        raise ValueError("expected RSA SubjectPublicKeyInfo")
    return der


def _key_tags(text: bytes) -> dict[bytes, bytes]:
    """RFC 6376 §§3.2, 3.6.1. Validate tags before interpreting an empty p=."""
    tags: dict[bytes, bytes] = dkim.parse_tag_value(text)
    if not all(_TAG.fullmatch(name) for name in tags):
        raise ValueError("invalid DKIM tag name")
    if b"v" in tags and (next(iter(tags)) != b"v" or tags[b"v"] != b"DKIM1"):
        raise ValueError("invalid DKIM key version")
    if tags.get(b"k", b"rsa") not in {b"rsa", b"ed25519"}:
        raise ValueError("unsupported key algorithm")
    return tags


def _saved_key(owner: str, text: bytes) -> SavedKey | None:
    """Fingerprint the supplied DER bytes and take the key size from dkimpy."""
    tags = _key_tags(text)
    strict_identity = _key_restrictions(tags)
    if not tags[b"p"]:
        return None
    if tags.get(b"k") == b"ed25519":
        der = public_spki(base64.b64decode(b"".join(tags[b"p"].split()), validate=True))
        key = SigningKey(
            owner=owner, algorithm="Ed25519", bits=256, spki_sha256=hashlib.sha256(der).hexdigest()
        )
        return SavedKey(key, text, strict_identity, der)
    der = _rsa_spki(tags[b"p"])
    # dkimpy 1.1.8 expects a single service. After checking the complete list,
    # project just email to its callback. The signed message remains byte exact.
    if b":" in tags.get(b"s", b""):
        tags[b"s"] = b"email"
        text = b"; ".join(name + b"=" + value for name, value in tags.items())
    _, bits, _, _ = dkim.evaluate_pk(owner.encode("ascii"), text)
    key = SigningKey(
        owner=owner, algorithm="RSA", bits=bits, spki_sha256=hashlib.sha256(der).hexdigest()
    )
    return SavedKey(key, text, strict_identity, der)


def key_from_txt(owner: str, text: bytes) -> SavedKey | None:
    """Parse one TXT record. None denotes revocation, malformed data raises ValueError."""
    try:
        return _saved_key(owner, text)
    except (
        ASN1FormatError,
        AssertionError,  # dkimpy validates ASN.1 NULL length with an assertion.
        dkim.DKIMException,
        dkim.InvalidTagValueList,
        LookupError,
        TypeError,
        ValueError,
        OverflowError,
    ) as exc:
        raise ValueError("invalid or unsupported DKIM key") from exc


def read_key(path: Path) -> SavedKey:
    """Read the lab's saved TXT response. Never echo parser details or the record."""
    if not path.is_file():
        raise TargetParseError("expected a saved DKIM response file")
    with path.open("rb") as stream:
        raw = stream.read(_MAX_RESPONSE + 1)
    if len(raw) > _MAX_RESPONSE:
        raise TargetParseError("saved DKIM response exceeds 65535 bytes")
    try:
        response = (
            dns.message.from_wire(raw)
            if path.suffix.lower() == ".wire"
            else dns.message.from_text(raw.decode("ascii"))
        )
        owner, text = _answer(response)
        saved = key_from_txt(owner, text)
        if saved is None:
            raise ValueError("revoked DKIM key")
        return saved
    except (dns.exception.DNSException, LookupError, TypeError, ValueError, OverflowError) as exc:
        raise TargetParseError("invalid or unsupported saved DKIM response") from exc
