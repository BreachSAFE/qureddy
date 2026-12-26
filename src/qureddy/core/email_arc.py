# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""ARC fields → sequence and signing owners → separate supplied-key outcome.

The final sealer's cv tag never sets the local verification result. No
Authentication-Results values, signature bytes or mailbox details leave the parser.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from qureddy.core.algorithm_profile import classify_signature_algorithm
from qureddy.core.crypto_strength import classical_security_level_for_family
from qureddy.core.target_models import HOSTNAME_PATTERN

if TYPE_CHECKING:
    from qureddy.core.algorithm_profile import AlgorithmProfile

MAX_ARC_SETS = 50  # RFC 8617 §§4.2.1, 5.2
_ED25519_PUBLIC_BITS = 256  # RFC 8463 §3
type ARCAlgorithm = Literal["rsa-sha256", "ed25519-sha256", "rsa-sha1"]
_Owner = Annotated[
    str,
    Field(
        max_length=253,
        pattern=r"^[a-z0-9-]+(\.[a-z0-9-]+)*\._domainkey\.[a-z0-9-]+(\.[a-z0-9-]+)*$",
    ),
]
type ARCReason = Literal[
    "invalid_header",
    "invalid_set",
    "invalid_cv",
    "missing_keys",
    "unsupported_method",
    "signature_failed",
    "source_mismatch",
]


_OUTCOMES: dict[tuple[str, str], frozenset[ARCReason | None]] = {
    ("invalid", "unchecked"): frozenset({"invalid_header", "invalid_set", "invalid_cv"}),
    ("complete", "unchecked"): frozenset(
        {None, "missing_keys", "unsupported_method", "source_mismatch"}
    ),
    ("complete", "pass"): frozenset({None}),
    ("complete", "fail"): frozenset({"signature_failed"}),
}


class ARCSignature(BaseModel):
    """One declared method and its signing owner. A key size never asserts verification."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)
    instance: int = Field(strict=True, ge=1, le=MAX_ARC_SETS)
    role: Literal["ams", "seal"]
    owner: _Owner
    algorithm: ARCAlgorithm | None
    primitive: Literal["signature"] = "signature"
    key_bits: int | None = Field(default=None, strict=True, gt=0)

    @field_validator("owner")
    @classmethod
    def _check_labels(cls, owner: str) -> str:
        selector, _, signer = owner.partition("._domainkey.")
        if not HOSTNAME_PATTERN.fullmatch(selector) or not HOSTNAME_PATTERN.fullmatch(signer):
            raise ValueError("invalid ARC signing owner")
        return owner

    @model_validator(mode="after")
    def _consistent(self) -> ARCSignature:
        if self.key_bits is not None:
            if self.algorithm is None:
                raise ValueError("unknown ARC method cannot identify a signing key")
            if self.algorithm == "ed25519-sha256" and self.key_bits != _ED25519_PUBLIC_BITS:
                raise ValueError("invalid Ed25519 public key size")
        return self

    @property
    def profile(self) -> AlgorithmProfile | None:
        """Use the same signature classification for summary inventory and CBOM."""
        return classify_signature_algorithm(self.algorithm) if self.algorithm else None

    @property
    def classical_security_level(self) -> int | None:
        """Use the shared signature profile and the measured signing key, when available."""
        profile = self.profile
        if profile is None or not profile.family:
            return None
        return profile.classical_security_level or classical_security_level_for_family(
            profile.family, self.key_bits
        )

    def requires_key(self, latest: int) -> bool:
        """RFC 8617 §5.2 checks every seal and only requires the latest AMS."""
        return self.role == "seal" or self.instance == latest


def verification_owners(signatures: tuple[ARCSignature, ...], latest: int) -> tuple[str, ...]:
    """Deduplicate lookups without collapsing the declarations for a repeated signer."""
    return tuple(sorted({sig.owner for sig in signatures if sig.requires_key(latest)}))


class ARCObservation(BaseModel):
    """One message's structural ARC status and optional offline verification."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)
    sets: int = Field(strict=True, ge=0, le=MAX_ARC_SETS)
    structure: Literal["complete", "invalid"]
    owners: tuple[_Owner, ...] = Field(default=(), max_length=MAX_ARC_SETS + 1)
    signatures: tuple[ARCSignature, ...] = Field(default=(), max_length=2 * MAX_ARC_SETS)
    verification: Literal["unchecked", "pass", "fail"] = "unchecked"
    reason: ARCReason | None = None

    @property
    def algorithm(self) -> ARCAlgorithm | None:
        """A mixed or unknown chain has no single algorithm to put on the finding."""
        methods = {sig.algorithm for sig in self.signatures}
        return methods.pop() if len(methods) == 1 else None

    @property
    def key_bits(self) -> int | None:
        """Summarize only the keys needed for verification, including missing keys."""
        sizes = {sig.key_bits for sig in self.signatures if sig.requires_key(self.sets)}
        return sizes.pop() if self.algorithm and len(sizes) == 1 else None

    def _check_signatures(self) -> None:
        """Require one AMS and seal per set in canonical order before trusting any owner."""
        positions = [(i, role) for i in range(1, self.sets + 1) for role in ("ams", "seal")]
        if not positions or positions != [(sig.instance, sig.role) for sig in self.signatures]:
            raise ValueError("expected one ARC message signature and seal per instance")
        if self.owners != verification_owners(self.signatures, self.sets):
            raise ValueError("ARC signatures disagree with verification owners")
        for sig in self.signatures:
            self._check_key(sig)

    def _check_key(self, sig: ARCSignature) -> None:
        """A replay cannot promote a historical declaration or a missing key to a pass."""
        if not sig.requires_key(self.sets) or self.reason == "source_mismatch":
            if sig.key_bits is not None:
                raise ValueError("unattributed ARC key size")
        elif self.verification == "pass" and sig.key_bits is None:
            raise ValueError("missing ARC verification key size")

    @model_validator(mode="after")
    def _consistent(self) -> ARCObservation:
        """A malformed set cannot authorize key selection or a cryptographic verdict."""
        allowed = _OUTCOMES.get((self.structure, self.verification), frozenset())
        if self.reason not in allowed:
            raise ValueError("inconsistent ARC verification status")
        if self.structure == "complete":
            self._check_signatures()
        elif self.owners or self.signatures:
            raise ValueError("an invalid ARC chain cannot identify signing keys")
        return self
