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


def _rsa_key(owner: str, text: bytes) -> SigningKey:
    """Fingerprint only the supplied DER SubjectPublicKeyInfo, never a bare PKCS#1 blob."""
    tags = dkim.parse_tag_value(text)
    if (
        tags.get(b"k", b"rsa") != b"rsa"
        or b"sha256" not in tags.get(b"h", b"sha256").split(b":")
        or not {b"email", b"*"}.intersection(tags.get(b"s", b"*").split(b":"))
        or tags.get(b"t")
    ):
        raise ValueError("unsupported key restrictions")
    der = base64.b64decode(b"".join(tags[b"p"].split()), validate=True)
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
        return SavedKey(_rsa_key(owner, text), text)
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
        raise TargetParseError("invalid or unsupported saved DKIM RSA response") from exc
