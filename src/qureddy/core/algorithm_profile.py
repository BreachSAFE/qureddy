# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Own protocol-neutral algorithm classification for output projections."""

from __future__ import annotations

import re
from typing import NamedTuple

from qureddy.core import pqc
from qureddy.core.crypto_catalog import AlgorithmSpec, ComponentRole, Protocol
from qureddy.core.crypto_catalog.builtin import SSH_KEX, TLS_GROUP_NAME, builtin_catalog
from qureddy.core.crypto_strength import classical_security_level_for_family
from qureddy.core.protocol_identifiers import tls_group_name
from qureddy.core.signatures import classify_pqc_signature

_CLASSICAL_KEX_CURVES: tuple[tuple[re.Pattern[str], re.Pattern[str], str], ...] = (
    (
        re.compile(r"(?<![a-z0-9])(?:x25519|curve25519)(?![a-z0-9])"),
        re.compile(r"(?:x25519|curve25519)"),
        "x25519",
    ),
    (re.compile(r"(?<![a-z0-9])x448(?![a-z0-9])"), re.compile(r"x448"), "x448"),
    (
        re.compile(r"^secp256r1$|(?<![a-z0-9])nistp256(?![a-z0-9])"),
        re.compile(r"(?:secp256|nistp256|prime256v1)"),
        "ecdh-p-256",
    ),
    (
        re.compile(r"^secp384r1$|(?<![a-z0-9])nistp384(?![a-z0-9])"),
        re.compile(r"(?:secp384|nistp384)"),
        "ecdh-p-384",
    ),
    (
        re.compile(r"^secp521r1$|(?<![a-z0-9])nistp521(?![a-z0-9])"),
        re.compile(r"(?:secp521|nistp521)"),
        "ecdh-p-521",
    ),
)
_SIGNATURE_CURVES = (
    (re.compile(r"(?:ecdsa[_-](?:secp)?256|nistp256)"), "ecdsa-p-256"),
    (re.compile(r"(?:ecdsa[_-](?:secp)?384|nistp384)"), "ecdsa-p-384"),
    (re.compile(r"(?:ecdsa[_-](?:secp)?521|nistp521)"), "ecdsa-p-521"),
    (re.compile(r"ed25519"), "ed25519"),
    (re.compile(r"ed448"), "ed448"),
)
# The OpenSSH security-key and certificate names include the protocol suffix.
_CLASSICAL_SIGNATURE_FAMILY_RULES = (
    (
        {
            "ecdsa",
            "sk-ecdsa-sha2-nistp256@openssh.com",
            "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
            "sk-ecdsa-sha2-nistp384@openssh.com",
            "sk-ecdsa-sha2-nistp384-cert-v01@openssh.com",
        },
        ("ecdsa-", "ecdsa_"),
        "ECDSA",
    ),
    (
        {"rsa", "rsae", "rsassa", "rsassapss", "rsaencryption"},
        ("rsa-", "rsa_", "rsassa-", "rsassa_", "ssh-rsa"),
        "RSA",
    ),
    (
        {
            "ed25519",
            "ed25519-sha256",
            "ed448",
            "ssh-ed25519",
            "ssh-ed448",
            "ssh-ed25519-cert-v01@openssh.com",
            "sk-ssh-ed25519@openssh.com",
            "sk-ssh-ed25519-cert-v01@openssh.com",
        },
        (),
        "EdDSA",
    ),
    ({"dsa"}, ("dsa-", "dsa_", "ssh-dss"), "DSA"),
    ({"schnorr"}, ("schnorr-", "schnorr_"), "Schnorr"),
)


class AlgorithmProfile(NamedTuple):
    """Describe output-neutral key-exchange classification facts."""

    primitive: str
    nist_quantum_security_level: int | None
    parameter_set_identifier: str | None = None
    curve: str | None = None
    classical_security_level: int | None = None
    is_hybrid: bool = False
    family: str | None = None


def classify_key_exchange(name: str) -> AlgorithmProfile | None:
    """Classify a TLS, SSH or IKE key-exchange identifier conservatively."""
    return (
        _registered_kex(Protocol.TLS, TLS_GROUP_NAME, name)
        or _registered_kex(Protocol.SSH, SSH_KEX, name)
        or _observed_kex(name)
    )


def _observed_kex(name: str) -> AlgorithmProfile | None:
    """Preserve wire spellings and structural evidence outside registered methods."""
    lowered = name.lower()
    return (
        _classify_pqc_kem(name, lowered)
        or _classify_classical_kex(lowered)
        or _classify_kex_fallback(lowered)
    )


def _classify_pqc_kem(name: str, lowered: str) -> AlgorithmProfile | None:
    if not pqc.is_pq_kem(name):
        return None
    parameters = pqc.pq_kem_category(name)
    parameter_set, level = parameters if parameters is not None else (None, None)
    classical_level = next(
        (
            builtin_catalog().algorithms_by_id[key].facts.classical_security_level
            for _standalone, hybrid, key in _CLASSICAL_KEX_CURVES
            if hybrid.search(lowered)
        ),
        None,
    )
    return AlgorithmProfile(
        "kem",
        level,
        parameter_set_identifier=parameter_set,
        classical_security_level=classical_level,
        is_hybrid=classical_level is not None,
        family="KEM",
    )


def classify_named_kex(protocol: Protocol, namespace: str, name: str) -> AlgorithmProfile | None:
    """Scope assigned names to their protocol before interpreting device-specific labels."""
    return _registered_kex(protocol, namespace, name) or _observed_kex(name)


def _registered_kex(protocol: Protocol, namespace: str, name: str) -> AlgorithmProfile | None:
    parts = dict(builtin_catalog().resolve_components(protocol, namespace, name))
    if not parts:
        return None
    if standalone := parts.get(ComponentRole.KEY_ESTABLISHMENT):
        return _curve_profile(standalone)
    classical = parts.get(ComponentRole.TRADITIONAL_COMPONENT)
    kem = parts.get(ComponentRole.POST_QUANTUM_COMPONENT)
    if classical is None or kem is None:
        return None
    return AlgorithmProfile(
        "kem",
        kem.facts.nist_quantum_security_level,
        parameter_set_identifier=kem.facts.parameter_set_identifier,
        classical_security_level=classical.facts.classical_security_level,
        is_hybrid=True,
        family="KEM",
    )


def _curve_profile(algorithm: AlgorithmSpec | None) -> AlgorithmProfile | None:
    """Read the same named curve for SSH, TLS and IKE."""
    if algorithm is None or algorithm.facts.primitive is None or algorithm.facts.curve is None:
        return None
    return AlgorithmProfile(
        algorithm.facts.primitive.value,
        0,
        curve=algorithm.facts.curve,
        classical_security_level=algorithm.facts.classical_security_level,
        family="EC",
    )


def _classify_classical_kex(lowered: str) -> AlgorithmProfile | None:
    # RFC 9846 §4.3.7 and RFC 7919 Appendix A. Read a modulus size only from
    # a registered group. RFC 5480 §2.1.1.1 identifies the named curve aliases.
    if lowered.startswith("ecp"):
        # Native evidence spells the same registry alias ECP-256, swanctl uses ecp256.
        alias = lowered.replace("ecp-", "ecp", 1)
        return _curve_profile(builtin_catalog().resolve_algorithm("ike.ecp-name", alias))
    registered = tls_group_name(lowered)
    if registered and registered.startswith("ffdhe"):
        return _finite_field_profile(int(registered.removeprefix("ffdhe")))
    for standalone, _hybrid, key in _CLASSICAL_KEX_CURVES:
        if standalone.search(registered or lowered):
            return _curve_profile(builtin_catalog().algorithms_by_id[key])
    return None


# IANA IKE group names as printed by ike-scan. Only explicit MODP labels
# carry a size. An opaque transform number alone is not a key measurement.
_MODP_NAME = re.compile(r"(?:modp([0-9]+)|([0-9]+)-bit_modp_group)")


def modp_group_bits(name: str) -> int | None:
    """Require an exact registered group before assigning a size to a device spelling."""
    if match := _MODP_NAME.fullmatch(name.casefold()):
        bits = match[1] or match[2]
        if builtin_catalog().resolve_algorithm("standard-name", f"{bits}-bit MODP Group"):
            return int(bits)
    return None


def _finite_field_profile(bits: int) -> AlgorithmProfile:
    """Named TLS and IKE groups share the reviewed finite-field strength table."""
    return AlgorithmProfile(
        "key-agree",
        0,
        family="FFDH",
        classical_security_level=classical_security_level_for_family("FFDH", bits),
    )


def _classify_kex_fallback(lowered: str) -> AlgorithmProfile | None:
    if (bits := modp_group_bits(lowered)) is not None:
        return _finite_field_profile(bits)
    if lowered.startswith("diffie-hellman"):
        return AlgorithmProfile("key-agree", 0, family="FFDH")
    if lowered.startswith("rsa"):
        return AlgorithmProfile("pke", 0, family="RSA")
    return None


def classify_signature_algorithm(name: str) -> AlgorithmProfile | None:
    """Classify a certificate or host-key signature identifier conservatively."""
    classified = classify_pqc_signature(name)
    if classified is not None:
        parameter_set, level = classified
        family = "SLH-DSA" if parameter_set.upper().startswith("SLH-DSA") else "ML-DSA"
        return AlgorithmProfile(
            "signature", level, parameter_set_identifier=parameter_set.upper(), family=family
        )
    return _classify_classical_signature(name.lower())


def _classify_classical_signature(lowered: str) -> AlgorithmProfile | None:
    family = _classical_signature_family(lowered)
    if family is None:
        return None
    catalog = builtin_catalog()
    classical_level = next(
        (
            catalog.algorithms_by_id[key].facts.classical_security_level
            for pattern, key in _SIGNATURE_CURVES
            if pattern.search(lowered)
        ),
        None,
    )
    if re.search(r"schnorr[_-](?:secp)?256k1", lowered):
        classical_level = classical_security_level_for_family("EC", 256)
    return AlgorithmProfile("signature", 0, classical_security_level=classical_level, family=family)


def _classical_signature_family(lowered: str) -> str | None:
    """Recognize canonical signature spellings without accepting vendor substrings."""
    for exact, prefixes, family in _CLASSICAL_SIGNATURE_FAMILY_RULES:
        if lowered in exact or lowered.startswith(prefixes):
            return family
    if lowered.startswith(("sha", "md")) and "withrsa" in lowered:
        return "RSA"
    return None
