# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Conservative OID lookup for named cryptographic algorithms.

An OID identifies an algorithm or named parameter set, not an arbitrary packed
protocol name. Composite TLS/SSH suites and constructions such as SHA-256d do
not receive a component OID unless a single standards-defined identifier exists.

The values below are registered by FIPS 180-4/197/202/203/204/205, RFC 2268,
RFC 2311, RFC 3211, RFC 3279, RFC 5480, RFC 5758, RFC 7518, RFC 8017,
RFC 8018, RFC 8332, RFC 8410, and SEC 2.
"""

from __future__ import annotations

from types import MappingProxyType

from qureddy.core.crypto_catalog.builtin import builtin_catalog
from qureddy.core.signatures import pqc_signature_oid

_ALGORITHM_OIDS = MappingProxyType(
    {
        # FIPS 180-4 and RFC 5758.
        "sha-1": "1.3.14.3.2.26",
        "sha-224": "2.16.840.1.101.3.4.2.4",
        "sha-512": "2.16.840.1.101.3.4.2.3",
        "ripemd-160": "1.3.36.3.2.1",
        # PKCS#5 / RFC 2268, RFC 2311, RFC 3211, RFC 8018, and RFC 7518.
        # These are standalone cipher names only; packed TLS/SSH suite names
        # remain without an OID because no one OID identifies the whole suite.
        "des-cbc": "1.3.14.3.2.7",
        "rc4": "1.2.840.113549.3.4",
        "rc2-cbc": "1.2.840.113549.3.2",
        "des-ede3-cbc": "1.2.840.113549.3.7",
        "aes-128-cbc": "2.16.840.1.101.3.4.1.2",
        "aes-128-gcm": "2.16.840.1.101.3.4.1.6",
        "aes-192-cbc": "2.16.840.1.101.3.4.1.22",
        "aes-192-gcm": "2.16.840.1.101.3.4.1.26",
        "aes-256-cbc": "2.16.840.1.101.3.4.1.42",
        "aes-256-gcm": "2.16.840.1.101.3.4.1.46",
        # RFC 3279, RFC 5480, RFC 8410, and SEC 2.
        "rsaencryption": "1.2.840.113549.1.1.1",
        "ecdsa-with-sha1": "1.2.840.10045.4.1",
        "ecdsa-with-sha256": "1.2.840.10045.4.3.2",
        "ecdsa-with-sha384": "1.2.840.10045.4.3.3",
        "ecdsa-with-sha512": "1.2.840.10045.4.3.4",
        "ed25519": "1.3.101.112",
        "ed448": "1.3.101.113",
        "x25519": "1.3.101.110",
        "x448": "1.3.101.111",
        "nistp256": "1.2.840.10045.3.1.7",
        "p-256": "1.2.840.10045.3.1.7",
        "secp256k1": "1.3.132.0.10",
        "nistp384": "1.3.132.0.34",
        "p-384": "1.3.132.0.34",
        "nistp521": "1.3.132.0.35",
        "p-521": "1.3.132.0.35",
        # RFC 8017 and RFC 8332. RSA-PSS is parameterized and is intentionally
        # omitted: a packed TLS name is not enough to serialize its parameters.
        "sha256withrsaencryption": "1.2.840.113549.1.1.11",
        "sha384withrsaencryption": "1.2.840.113549.1.1.12",
        "sha512withrsaencryption": "1.2.840.113549.1.1.13",
        "ssh-rsa": "1.2.840.113549.1.1.5",
        "rsa-sha2-256": "1.2.840.113549.1.1.11",
        "rsa-sha2-384": "1.2.840.113549.1.1.12",
        "rsa-sha2-512": "1.2.840.113549.1.1.13",
        # RFC 2104 / RFC 4231.
        "hmac-sha1": "1.3.6.1.5.5.8.1.2",
        "hmac-sha256": "1.2.840.113549.2.9",
        "hmac-sha384": "1.2.840.113549.2.10",
        "hmac-sha512": "1.2.840.113549.2.11",
    }
)

_ALGORITHM_OID_ALIASES = MappingProxyType(
    {
        "secp256r1": "p-256",
        "secp384r1": "p-384",
        "secp521r1": "p-521",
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
    normalized = name.strip().casefold().replace("_", "-")
    normalized = _ALGORITHM_OID_ALIASES.get(normalized, normalized)
    if normalized.startswith("hmac-sha2-"):
        digest = normalized.removeprefix("hmac-sha2-").split("-", 1)[0]
        normalized = f"hmac-sha{digest}"
    return pqc_signature_oid(name) or _ALGORITHM_OIDS.get(normalized) or _catalog_oid(normalized)


def _catalog_oid(name: str) -> str | None:
    """Only a standalone algorithm with an unambiguous OID can supply a component OID."""
    algorithm = builtin_catalog().resolve_algorithm("standard-name", name)
    return algorithm.oid if algorithm else None


def certificate_algorithm_matches(name: str, oid: str) -> bool:
    """Compare an X.509 algorithm name or dotted identifier with its encoded OID."""
    if name[:1].isdigit():
        return name == oid
    # Parameterized certificate identifiers describe the encoded algorithm only.
    certificate_names = {
        "id-ecpublickey": "1.2.840.10045.2.1",
        "rsassapss": "1.2.840.113549.1.1.10",
        "sha1withrsaencryption": "1.2.840.113549.1.1.5",
        "md5withrsaencryption": "1.2.840.113549.1.1.4",
    }
    known = algorithm_oid(name) or certificate_names.get(name.casefold())
    if known:
        return known == oid
    # Keep unfamiliar names only for algorithms outside the current vocabulary.
    return not (
        builtin_catalog().resolve_algorithm("oid", oid) is not None
        or oid in _ALGORITHM_OIDS.values()
        or oid in certificate_names.values()
        or pqc_signature_oid(oid)
    )
