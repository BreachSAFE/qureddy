# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""DNSSEC answer → key fingerprints, delegation digests and covered signatures.

These fields describe publication only. A resolver verdict belongs to the
response as a whole, including during a key rollover.
"""

from __future__ import annotations

import hashlib
import operator
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from qureddy.core.crypto_catalog import Protocol
from qureddy.core.crypto_catalog.builtin import digest_name
from qureddy.core.dnssec import RRSIGDetail, dnssec_algorithm

type InventoryQuestion = Literal["DNSKEY", "DS", "CDS", "CDNSKEY"]
INVENTORY_QUESTIONS: tuple[InventoryQuestion, ...] = ("DNSKEY", "DS", "CDS", "CDNSKEY")
_SHA256 = Annotated[str, Field(strict=True, pattern=r"^[0-9a-f]{64}$")]
# https://www.iana.org/assignments/ds-rr-types/ lists GOST and SM3 assignments
# outside the catalog. Check wire lengths without assigning an algorithm identity.
_OTHER_DIGEST_BYTES = {3: 32, 5: 32, 6: 32}


def digest_size_bytes(name: str) -> int:
    """Read the declared digest width for DS and TLSA without hashing evidence."""
    return hashlib.new(name.lower().replace("-", ""), usedforsecurity=False).digest_size


class _KeyReference(BaseModel):
    """The algorithm and key tag identify candidates. Key tags can collide."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)
    algorithm: int = Field(strict=True, ge=1, le=255)
    algorithm_name: str
    key_tag: int = Field(strict=True, ge=0, le=65535)

    @model_validator(mode="after")
    def _check_algorithm(self) -> _KeyReference:
        if self.algorithm_name != dnssec_algorithm(self.algorithm):
            raise ValueError("inconsistent DNSSEC algorithm name")
        return self


class DNSKeyDetail(_KeyReference):
    """Separate the public key fingerprint from the owner-bound DS digest."""

    flags: int = Field(strict=True, ge=0, le=65535)
    protocol: Literal[3]
    fingerprint_sha256: _SHA256
    ds_sha256: _SHA256


class DelegationDetail(_KeyReference):
    """A DS or CDS digest as published, independent of any local key match."""

    digest_type: int = Field(strict=True, ge=1, le=255)
    digest: str = Field(strict=True, max_length=128, pattern=r"^([0-9a-f]{2})+$")

    @property
    def hash_algorithm(self) -> str | None:
        """Use the same assignment for digest validation and inventory."""
        return digest_name(Protocol.DNSSEC, "iana-dnssec.ds-digest", self.digest_type)

    @model_validator(mode="after")
    def _check_digest(self) -> DelegationDetail:
        name = self.hash_algorithm
        size = digest_size_bytes(name) if name else _OTHER_DIGEST_BYTES.get(self.digest_type)
        if size and len(self.digest) != 2 * size:
            raise ValueError("invalid delegation digest length")
        return self


class DNSInventory(BaseModel):
    """Bind redacted metadata to its question on collection and replay."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)
    keys: tuple[DNSKeyDetail, ...] = Field(default=(), max_length=256, exclude_if=operator.not_)
    delegations: tuple[DelegationDetail, ...] = Field(
        default=(), max_length=256, exclude_if=operator.not_
    )
    delete_signal: bool = Field(default=False, strict=True, exclude_if=operator.not_)
    details: tuple[RRSIGDetail, ...] = Field(default=(), max_length=256, exclude_if=operator.not_)

    def check_inventory(self, answer_type: str | None) -> None:
        """RFC 8078 §4 deletion signals contain neither a public key nor a DS digest."""
        if self.delete_signal and answer_type not in {"CDS", "CDNSKEY"}:
            raise ValueError("unexpected delegation deletion signal")
        kind = None if self.delete_signal else answer_type
        if bool(self.keys) != (kind in {"DNSKEY", "CDNSKEY"}):
            raise ValueError("expected key details only for key answers")
        if bool(self.delegations) != (kind in {"DS", "CDS"}):
            raise ValueError("expected delegation details only for DS or CDS answers")
        self._check_signatures(answer_type)

    def _check_signatures(self, answer_type: str | None) -> None:
        """Only a saved RRSIG answer can carry details without a live signer identity."""
        if answer_type == "RRSIG" and not self.details:
            raise ValueError("missing signature details")
        for detail in self.details:
            if (detail.signer is None) != (answer_type == "RRSIG"):
                raise ValueError("inconsistent signature source")
            if detail.signer is not None and answer_type != detail.type_covered:
                raise ValueError("signature does not cover the answer")
