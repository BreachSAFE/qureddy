# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Conservative OID lookup for named cryptographic algorithms.

An OID identifies an algorithm or named parameter set, not an arbitrary packed
protocol name. Composite TLS/SSH suites and constructions such as SHA-256d do
not receive a component OID unless a single standards-defined identifier exists.

The packaged catalog owns registered identities. Keep protocol spellings
and the few legacy identifiers outside its source set here.
"""

from __future__ import annotations

from types import MappingProxyType

from qureddy.core.crypto_catalog.builtin import builtin_catalog, ssh_transport_component
from qureddy.core.signatures import pqc_signature_oid

_ALGORITHM_OIDS = MappingProxyType(
    {
        # RFC 2268, RFC 2311, RFC 8018. These are standalone legacy ciphers.
        "des-cbc": "1.3.14.3.2.7",
        "rc4": "1.2.840.113549.3.4",
        "rc2-cbc": "1.2.840.113549.3.2",
    }
)

_ALGORITHM_OID_ALIASES = MappingProxyType(
    {
        "ssh-rsa": "sha1withrsaencryption",
        "rsa-sha2-256": "sha256withrsaencryption",
        "rsa-sha2-384": "sha384withrsaencryption",
        "rsa-sha2-512": "sha512withrsaencryption",
        # IANA HMAC-SHA and PKCS hmacWithSHA1 use distinct OIDs.
        "hmac-sha1": "hmac-sha",
        "hmac-sha256": "hmac-sha-256",
        "hmac-sha384": "hmac-sha-384",
        "hmac-sha512": "hmac-sha-512",
        "ecdsa-secp256r1-sha256": "ecdsa-with-sha256",
        "ecdsa-sha2-nistp256": "ecdsa-with-sha256",
        "ecdsa-secp384r1-sha384": "ecdsa-with-sha384",
        "ecdsa-sha2-nistp384": "ecdsa-with-sha384",
        "ecdsa-secp521r1-sha512": "ecdsa-with-sha512",
        "ecdsa-sha2-nistp521": "ecdsa-with-sha512",
        "ssh-ed25519": "ed25519",
        "ssh-ed448": "ed448",
    }
)


def algorithm_oid(name: str) -> str | None:
    """Return a verified OID for one standalone algorithm name, if available."""
    # SSH MAC names are case-sensitive, including the OpenSSH EtM suffix.
    if mac := ssh_transport_component("ssh.mac", name):
        return mac[1].oid
    normalized = name.strip().casefold().replace("_", "-")
    normalized = _ALGORITHM_OID_ALIASES.get(normalized, normalized)
    return _catalog_oid(normalized) or pqc_signature_oid(name) or _ALGORITHM_OIDS.get(normalized)


def _catalog_oid(name: str) -> str | None:
    """Only a standalone algorithm with an unambiguous OID can supply a component OID."""
    algorithm = builtin_catalog().resolve_algorithm("standard-name", name)
    return algorithm.oid if algorithm else None


def certificate_algorithm_matches(name: str, oid: str) -> bool:
    """Compare an X.509 algorithm name or dotted identifier with its encoded OID."""
    if name[:1].isdigit():
        return name == oid
    # Parameterized certificate identifiers describe the encoded algorithm only.
    certificate_names = {"md5withrsaencryption": "1.2.840.113549.1.1.4"}
    normalized = "id-RSASSA-PSS" if name.casefold() == "rsassapss" else name
    known = algorithm_oid(normalized) or certificate_names.get(name.casefold())
    if known:
        return known == oid
    # Keep unfamiliar names only for algorithms outside the current vocabulary.
    return not (
        builtin_catalog().resolve_algorithm("oid", oid) is not None
        or oid in _ALGORITHM_OIDS.values()
        or oid in certificate_names.values()
    )
