# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""TLSA presentation data → validated association digests without certificate or key bytes."""

from __future__ import annotations

import hashlib
import re
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from qureddy.core.crypto_catalog import Protocol
from qureddy.core.crypto_catalog.builtin import digest_name

# RFC 6698 §§2.1 and 2.2. The first three fields are unsigned octets. Whitespace
# may split the hexadecimal association data. Matching type 0 contains raw data.
_OCTET_MAX = 255
_Octet = Annotated[int, Field(strict=True, ge=0, le=_OCTET_MAX)]
_MATCHING_TYPE_NS = "iana-dane.matching-type"
_TLSA = re.compile(
    r"([0-9]{1,3})[ \t]+([0-9]{1,3})[ \t]+([0-9]{1,3})[ \t]+([A-Fa-f0-9][A-Fa-f0-9 \t]*)"
)


class TLSAAssociation(BaseModel):
    """A published SHA-256 or SHA-512 digest. Peer matching and DNSSEC are independent."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    usage: _Octet
    selector: _Octet
    matching_type: int = Field(strict=True, ge=1, le=2)
    association_digest: str = Field(strict=True, max_length=128, pattern=r"^[0-9a-f]+$")

    @model_validator(mode="after")
    def _check_length(self) -> TLSAAssociation:
        if (
            len(self.association_digest)
            != 2 * hashlib.new(self.hash_algorithm.lower().replace("-", "")).digest_size
        ):
            raise ValueError("TLSA digest length contradicts the matching type")
        return self

    @property
    def hash_algorithm(self) -> str:
        """Return the declared TLSA matching algorithm, independent of peer verification."""
        name = digest_name(Protocol.DANE, _MATCHING_TYPE_NS, self.matching_type)
        if name is None:
            raise ValueError("Unknown TLSA digest")
        return name

    @property
    def smtp_usable(self) -> bool:
        """RFC 7672 §3.1. This SMTP profile counts DANE-TA/EE Cert or SPKI digests."""
        return self.usage in {2, 3} and self.selector in {0, 1}


def parse_tlsa(value: str) -> TLSAAssociation | Literal["malformed", "unsupported"]:
    """Preserve malformed vs unsupported outcomes without returning arbitrary RDATA."""
    match = _TLSA.fullmatch(value.strip(" \t"))
    if not match:
        return "malformed"
    usage, selector, matching = map(int, match.group(1, 2, 3))
    digest = "".join(match[4].split())
    if max(usage, selector, matching) > _OCTET_MAX or len(digest) % 2:
        return "malformed"
    if digest_name(Protocol.DANE, _MATCHING_TYPE_NS, matching) is None:
        return "unsupported"
    try:
        return TLSAAssociation(
            usage=usage,
            selector=selector,
            matching_type=matching,
            association_digest=digest.lower(),
        )
    except ValidationError:
        return "malformed"


def tlsa_metadata(values: tuple[str, ...]) -> tuple[tuple[TLSAAssociation, ...], bool]:
    """Retain malformed input separately from unsupported methods after redaction."""
    parsed = tuple(map(parse_tlsa, values))
    digests = dict.fromkeys(item for item in parsed if isinstance(item, TLSAAssociation))
    return tuple(digests), "malformed" in parsed
