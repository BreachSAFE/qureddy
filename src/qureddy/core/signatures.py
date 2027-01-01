# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Certificate and CBOM views of catalog post-quantum signature identities."""

from __future__ import annotations

from qureddy.core.crypto_catalog import AlgorithmSpec, ComponentRole, CryptoPrimitive, Protocol
from qureddy.core.crypto_catalog.builtin import builtin_catalog


def pqc_signature(algorithm: str) -> AlgorithmSpec | None:
    """Accept a standalone NIST name, OID or registered TLS or SSH spelling."""
    catalog = builtin_catalog()
    namespace = "oid" if algorithm[:1].isdigit() else "standard-name"
    entry = catalog.resolve_algorithm(namespace, algorithm)
    if entry is None:
        parts = catalog.resolve_components(
            Protocol.TLS, "iana-tls.signature-name", algorithm.casefold()
        ) or catalog.resolve_components(Protocol.SSH, "iana-ssh.host-key", algorithm)
        entry = next((a for role, a in parts if role is ComponentRole.AUTHENTICATION), None)
    if (
        entry is None
        or entry.facts.primitive is not CryptoPrimitive.SIGNATURE
        or not entry.facts.nist_quantum_security_level
    ):
        return None
    return entry


def classify_pqc_signature(algorithm: str) -> tuple[str, int] | None:
    """Return the canonical name and parameter-set category when known."""
    entry = pqc_signature(algorithm)
    if entry is None or entry.facts.nist_quantum_security_level is None:
        return None
    return entry.name, entry.facts.nist_quantum_security_level


def pqc_signature_oid(algorithm: str) -> str | None:
    """Return the registered OID for a recognized FIPS 204/205 signature."""
    entry = pqc_signature(algorithm)
    return entry.oid if entry else None


def pqc_signature_standard(algorithm: str) -> str:
    """Return the FIPS document for a recognized signature family."""
    entry = pqc_signature(algorithm)
    catalog = builtin_catalog()
    record = catalog.nist_for(entry) if entry else None
    if record is None or len(record.specified_in) != 1:
        return "Unknown"
    publication = catalog.publications.get(record.specified_in[0])
    return publication.designation if publication else "Unknown"
