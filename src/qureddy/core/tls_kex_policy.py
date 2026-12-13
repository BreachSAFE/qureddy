# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Standards-backed TLS 1.2 key-exchange policy classification.

The policy is deliberately keyed by the canonical IANA suite name, not an
OpenSSL alias and not the symmetric cipher embedded in that name. RFC 10015
only changes TLS/DTLS 1.2; TLS 1.0/1.1 are governed by their own legacy
finding and TLS 1.3 does not use these suite constructions.
"""

from __future__ import annotations

from dataclasses import dataclass

from qureddy.core.tls_cipher_suites import cipher_suite_identity


@dataclass(frozen=True, slots=True)
class Tls12KeyExchangePolicy:
    """The independent policy facts for one affected TLS 1.2 construction."""

    construction: str
    reason_code: str
    requirement: str
    rfc_section: str
    severity: str


_STATIC_FFDH = Tls12KeyExchangePolicy(
    construction="non-ephemeral finite-field Diffie-Hellman",
    reason_code="tls12.non_ephemeral_ffdh",
    requirement="MUST NOT be selected",
    rfc_section="RFC 10015 Section 2",
    severity="high",
)
_EPHEMERAL_FFDH = Tls12KeyExchangePolicy(
    construction="finite-field DHE",
    reason_code="tls12.ffdh",
    requirement="MUST NOT be selected",
    rfc_section="RFC 10015 Section 3",
    severity="high",
)
_STATIC_RSA = Tls12KeyExchangePolicy(
    construction="static RSA",
    reason_code="tls12.static_rsa",
    requirement="MUST NOT be selected",
    rfc_section="RFC 10015 Section 4",
    severity="high",
)
_STATIC_ECDH = Tls12KeyExchangePolicy(
    construction="non-ephemeral ECDH",
    reason_code="tls12.non_ephemeral_ecdh",
    requirement="SHOULD NOT be selected",
    rfc_section="RFC 10015 Section 2",
    severity="medium",
)


def tls12_key_exchange_policy(observed_suite: str) -> Tls12KeyExchangePolicy | None:
    """Classify an affected TLS 1.2 suite, or return ``None``.

    Matching occurs after the observed spelling is resolved through the pinned
    IANA suite table. The explicit prefixes distinguish ECDHE from ECDH and
    avoid treating a modern TLS 1.3 suite as a TLS 1.2 construction.
    """
    canonical, identifiers = cipher_suite_identity(observed_suite)
    if not identifiers:
        return None
    if canonical.startswith(("TLS_DH_", "TLS_DH_anon_")):
        return _STATIC_FFDH
    if canonical.startswith(("TLS_DHE_", "TLS_PSK_DHE_")):
        return _EPHEMERAL_FFDH
    if canonical.startswith("TLS_RSA_"):
        return _STATIC_RSA
    if canonical.startswith("TLS_ECDH_"):
        return _STATIC_ECDH
    return None


__all__ = ["Tls12KeyExchangePolicy", "tls12_key_exchange_policy"]
