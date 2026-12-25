# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""A supplied DNS response binds one public key to one DKIM selector offline."""

from __future__ import annotations

import base64
import hashlib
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

from qureddy.core.email import SigningKey
from qureddy.core.errors import TargetParseError

if TYPE_CHECKING:
    from pathlib import Path

_MAX_RESPONSE = 65535


@dataclass(frozen=True)
class SavedKey:
    """The verifier callback only serves this exact owner and has no resolver fallback."""

    key: SigningKey
    record: bytes

    def lookup(self, name: bytes, *, timeout: int) -> bytes:
        """Accept dkimpy's timeout argument without starting any network operation."""
        del timeout
        if name.lower().removesuffix(b".") != self.key.owner.encode("ascii"):
            raise TargetParseError("DKIM verifier requested a different key")
        return self.record


def _answer(response: dns.message.Message) -> tuple[str, bytes]:
    """Reject ambiguous, truncated and indirect responses before parsing the key."""
    if (
        not response.flags & dns.flags.QR
        or response.flags & dns.flags.TC
        or response.rcode() != dns.rcode.NOERROR
    ):
        raise ValueError("expected a complete DNS response")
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


_ED25519_PUBLIC_BITS = 256


def _parse_key(owner: str, text: bytes) -> SigningKey:
    """Parse RSA or Ed25519 DKIM public key from DNS TXT record.

    RFC 8463 section 3 defines Ed25519 key format with k=ed25519.
    RFC 6376 section 3.6.1 defines RSA key format with k=rsa (default).
    """
    tags = dkim.parse_tag_value(text)
    key_type = tags.get(b"k", b"rsa")

    # Validate common restrictions
    if not {b"email", b"*"}.intersection(tags.get(b"s", b"*").split(b":")):
        raise ValueError("key service type does not include email")
    if tags.get(b"t"):
        raise ValueError("unsupported key flags")

    if key_type == b"ed25519":
        return _ed25519_key(owner, tags)
    elif key_type == b"rsa":
        return _rsa_key(owner, tags, text)
    else:
        raise ValueError(f"unsupported key type: {key_type.decode('ascii', errors='replace')}")


def _ed25519_key(owner: str, tags: dict[bytes, bytes]) -> SigningKey:
    """Parse Ed25519 public key per RFC 8463 section 3."""
    # Ed25519 requires sha256 hash
    if b"sha256" not in tags.get(b"h", b"sha256").split(b":"):
        raise ValueError("Ed25519 requires sha256 hash algorithm")

    # Ed25519 public key is 32 bytes raw, base64-encoded
    pubkey_b64 = tags.get(b"p", b"")
    if not pubkey_b64:
        raise ValueError("empty public key")

    pubkey_raw = base64.b64decode(b"".join(pubkey_b64.split()), validate=True)
    if len(pubkey_raw) != 32:
        raise ValueError(f"Ed25519 public key must be 32 bytes, got {len(pubkey_raw)}")

    # Create a synthetic SPKI-like hash for fingerprinting
    # Ed25519 OID is 1.3.101.112 = 06 03 2b 65 70
    ed25519_oid = bytes.fromhex("06032b6570")
    # Construct a minimal DER representation for hashing
    spki_der = ed25519_oid + pubkey_raw
    spki_sha256 = hashlib.sha256(spki_der).hexdigest()

    return SigningKey(
        owner=owner,
        algorithm="Ed25519",
        bits=_ED25519_PUBLIC_BITS,
        spki_sha256=spki_sha256,
    )


def _rsa_key(owner: str, tags: dict[bytes, bytes], text: bytes) -> SigningKey:
    """Fingerprint only the supplied DER SubjectPublicKeyInfo, never a bare PKCS#1 blob."""
    # RSA supports both sha1 and sha256, but sha256 is required for modern use
    hash_algos = tags.get(b"h", b"sha256").split(b":")
    if b"sha256" not in hash_algos and b"sha1" not in hash_algos:
        raise ValueError("RSA key hash algorithm not supported")

    der = base64.b64decode(b"".join(tags.get(b"p", b"").split()), validate=True)
    ((algorithm, key_data),) = asn1_parse(ASN1_Object, der)
    if algorithm[0] != bytes.fromhex("2a864886f70d010101") or key_data[0] != 0:
        raise ValueError("expected RSA SubjectPublicKeyInfo")
    _, bits, _, _ = dkim.evaluate_pk(owner.encode("ascii"), text)
    return SigningKey(
        owner=owner, algorithm="RSA", bits=bits, spki_sha256=hashlib.sha256(der).hexdigest()
    )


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
        return SavedKey(_parse_key(owner, text), text)
    except (
        ASN1FormatError,
        AssertionError,  # dkimpy validates ASN.1 NULL length with an assertion.
        dkim.DKIMException,
        dkim.InvalidTagValueList,
        dns.exception.DNSException,
        LookupError,
        TypeError,
        ValueError,
        OverflowError,
    ) as exc:
        raise TargetParseError("invalid or unsupported saved DKIM response") from exc
