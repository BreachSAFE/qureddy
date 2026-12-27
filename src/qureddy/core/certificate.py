# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Internal typed certificate observation shared by scanners and renderers."""

from __future__ import annotations

import base64
import hashlib
import re
from datetime import UTC, datetime
from operator import is_none
from types import MappingProxyType
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

_FROZEN = ConfigDict(frozen=True, extra="forbid")
# OpenSSL emits fixed English month abbreviations in its C-locale date format.
# An explicit map avoids the host-locale dependence of ``strptime("%b")``.
_OPENSSL_MONTHS = MappingProxyType(
    {
        month: index
        for index, month in enumerate(
            ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"),
            start=1,
        )
    }
)
# ``\s+`` accepts OpenSSL's space-padded single-digit days. The scanner only
# accepts the GMT and UTC labels that OpenSSL uses for certificate validity.
_OPENSSL_DATE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})\s+"
    r"(?P<year>\d{4})\s+(?P<tz>GMT|UTC)$"
)


def certificate_sha256(pem: str | None) -> str | None:
    """Identify the captured certificate by DER bytes, independent of file and PEM wrapping."""
    if not pem:
        return None
    encoded = re.search(
        r"-----BEGIN CERTIFICATE-----(?P<body>.*?)-----END CERTIFICATE-----",
        pem,
        re.DOTALL,
    )
    if encoded is None:
        return None
    try:
        der = base64.b64decode("".join(encoded.group("body").split()), validate=True)
    except ValueError:
        return None
    return hashlib.sha256(der).hexdigest() if der else None


def parse_openssl_date(text: str) -> datetime | None:
    """Parse a locale-independent ``openssl x509 -dates`` value."""
    match = _OPENSSL_DATE.match(text.strip()) if text else None
    month = _OPENSSL_MONTHS.get(match.group("mon")) if match else None
    if match is None or month is None:
        return None
    try:
        return datetime(
            int(match.group("year")),
            month,
            int(match.group("day")),
            int(match.group("hour")),
            int(match.group("minute")),
            int(match.group("second")),
            tzinfo=UTC,
        )
    except ValueError:
        return None


class ChainPosition(BaseModel):
    """Order of presentation only. A self-signed CA is not a verified trust anchor."""

    model_config = _FROZEN

    wire_index: int = Field(ge=0)
    display_index: int = Field(ge=0)
    root_status: Literal["observed", "not_observed"]


class _CertificateUsage(BaseModel):
    """Extension and algorithm facts shared by the captured and serialized certificate."""

    model_config = _FROZEN

    # None means this scanner did not read extensions. False records a failed read.
    input_kind: Literal["file", "directory"] | None = Field(default=None, exclude_if=is_none)
    usage_readable: bool | None = Field(default=None, exclude_if=is_none)
    public_key_oid: str | None = Field(default=None, exclude_if=is_none)
    key_usage: tuple[str, ...] | None = Field(default=None, exclude_if=is_none)
    extended_key_usage: tuple[str, ...] | None = Field(default=None, exclude_if=is_none)
    basic_constraints_critical: bool | None = Field(default=None, exclude_if=is_none)
    path_length_constraint: int | None = Field(default=None, ge=0, exclude_if=is_none)
    signature_hash: str | None = Field(default=None, exclude_if=is_none)


def _verified_signer_bits(cert: CertificateDetails | CertificateObservation) -> int | None:
    """Only a verified self-signature binds this subject key to the issuer signature."""
    return cert.public_key_bits if cert.is_self_signed is True else None


class CertificateDetails(_CertificateUsage):
    """Stable public certificate facts emitted by ``qureddy.scan.v1``."""

    subject: str
    issuer: str
    not_valid_before: str | None
    not_valid_after: str | None
    serial_number: str
    source_id: str | None = Field(
        default=None, pattern=r"^[0-9a-f]{16}(-block-[1-9][0-9]{0,9})?$", exclude_if=is_none
    )
    signature_algorithm: str
    public_key_algorithm: str | None = None
    public_key_bits: int | None = None
    is_self_signed: bool | None
    is_post_quantum_signature: bool
    certificate_role: str | None = Field(default=None, exclude_if=lambda value: value is None)
    chain: ChainPosition | None = Field(default=None, exclude_if=lambda value: value is None)
    is_ca: bool | None = Field(default=None, exclude_if=is_none)

    @property
    def verified_signer_bits(self) -> int | None:
        """Preserve signer attribution on serialized input."""
        return _verified_signer_bits(self)


class CertificateObservation(_CertificateUsage):
    """Certificate facts captured by the scan's single certificate probe.

    This typed observation lets alternate renderers reuse the exact
    bytes-derived result without performing another network fetch.
    """

    subject: str
    issuer: str
    not_before: str
    not_after: str
    serial: str
    signature_algorithm: str
    public_key_summary: str
    is_self_signed: bool | None
    is_post_quantum_signature: bool
    # #313: the certificate's own subject public key (algorithm name + size in bits),
    # parsed structurally from the x509 text. The leaf key is the quantum-relevant fact.
    # Optional so an older/partial observation (or a parse that found no key line) stays valid.
    public_key_algorithm: str | None = None
    public_key_bits: int | None = None
    public_key_sha256: str | None = None
    # X.509 Authority Key Identifier, retained for distinguishing same-name issuers in CBOM.
    authority_key_identifier: str | None = None
    certificate_role: str | None = Field(default=None, exclude_if=lambda value: value is None)
    chain: ChainPosition | None = Field(default=None, exclude_if=lambda value: value is None)
    is_ca: bool | None = Field(default=None, exclude=True, repr=False)
    source_path: str | None = Field(default=None, exclude=True, repr=False)
    # Offline PEM order is provenance, independent of any TLS wire order.
    source_block: int = Field(default=0, ge=0, exclude=True, repr=False)

    @property
    def verified_signer_bits(self) -> int | None:
        """Only verified self-signatures bind this subject key to the issuer signature."""
        return _verified_signer_bits(self)

    def _source_id(self) -> str | None:
        """Keep the offline path hash and PEM block identity across a JSON round trip."""
        if self.source_path is None:
            return None
        digest = hashlib.sha256(self.source_path.encode("utf-8")).hexdigest()[:16]
        return f"{digest}-block-{self.source_block}" if self.source_block else digest

    def public_details(self) -> CertificateDetails:
        """Project the internal observation onto the stable JSON contract."""
        not_before = parse_openssl_date(self.not_before)
        not_after = parse_openssl_date(self.not_after)
        return CertificateDetails(
            subject=self.subject,
            issuer=self.issuer,
            not_valid_before=not_before.isoformat() if not_before is not None else None,
            not_valid_after=not_after.isoformat() if not_after is not None else None,
            serial_number=self.serial,
            source_id=self._source_id(),
            signature_algorithm=self.signature_algorithm,
            signature_hash=self.signature_hash,
            public_key_algorithm=self.public_key_algorithm,
            public_key_bits=self.public_key_bits,
            is_self_signed=self.is_self_signed,
            is_post_quantum_signature=self.is_post_quantum_signature,
            certificate_role=self.certificate_role,
            chain=self.chain,
            input_kind=self.input_kind,
            usage_readable=self.usage_readable,
            public_key_oid=self.public_key_oid,
            key_usage=self.key_usage,
            extended_key_usage=self.extended_key_usage,
            is_ca=self.is_ca if self.usage_readable else None,
            basic_constraints_critical=self.basic_constraints_critical,
            path_length_constraint=self.path_length_constraint,
        )
