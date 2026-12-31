# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Own protocol-neutral algorithm classification for output projections."""

from __future__ import annotations

import re
from typing import NamedTuple

from qureddy.core import pqc
from qureddy.core.crypto_catalog import ComponentRole, Protocol
from qureddy.core.crypto_catalog.builtin import builtin_catalog
from qureddy.core.crypto_strength import classical_security_level_for_family
from qureddy.core.protocol_identifiers import tls_group_name
from qureddy.core.signatures import classify_pqc_signature

_CLASSICAL_KEX_CURVES: tuple[tuple[re.Pattern[str], re.Pattern[str], str, int], ...] = (
    # Classical strength is in bits, and the source is family-specific:
    # RFC 7748 s1/s7 names 128 for Curve25519 and 224 for Curve448; NIST
    # SP 800-57 Part 1 Rev. 5 Table 2 supplies the P-256/P-384/P-521 values.
    # The second pattern recognizes the same curve inside a hybrid KEX name;
    # keeping both match forms here avoids a second strength table (#1215).
    # Curve25519/Curve448 use RFC 7748's named security levels, not the
    # NIST-table band that would result from treating the field size as f.
    (
        re.compile(r"(?<![a-z0-9])(?:x25519|curve25519)(?![a-z0-9])"),
        re.compile(r"(?:x25519|curve25519)"),
        "curve25519",
        128,
    ),
    (re.compile(r"(?<![a-z0-9])x448(?![a-z0-9])"), re.compile(r"x448"), "curve448", 224),
    (
        re.compile(r"^secp256r1$|(?<![a-z0-9])nistp256(?![a-z0-9])"),
        re.compile(r"(?:secp256|nistp256|prime256v1)"),
        "P-256",
        128,
    ),
    (
        re.compile(r"^secp384r1$|(?<![a-z0-9])nistp384(?![a-z0-9])"),
        re.compile(r"(?:secp384|nistp384)"),
        "P-384",
        192,
    ),
    (
        re.compile(r"^secp521r1$|(?<![a-z0-9])nistp521(?![a-z0-9])"),
        re.compile(r"(?:secp521|nistp521)"),
        "P-521",
        256,
    ),
)
_CLASSICAL_SIGNATURE_STRENGTHS: tuple[tuple[re.Pattern[str], int], ...] = (
    (re.compile(r"(?:ecdsa[_-](?:secp)?256|nistp256)"), 128),
    (re.compile(r"(?:ecdsa[_-](?:secp)?384|nistp384)"), 192),
    (re.compile(r"(?:ecdsa[_-](?:secp)?521|nistp521)"), 256),
    (re.compile(r"ed25519"), 128),
    (re.compile(r"ed448"), 224),
    (re.compile(r"schnorr[_-](?:secp)?256k1"), 128),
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
    lowered = name.lower()
    profile = _classify_pqc_kem(name, lowered)
    if profile is not None:
        return profile
    profile = _classify_classical_kex(lowered)
    if profile is not None:
        return profile
    return _classify_kex_fallback(lowered)


def _classify_pqc_kem(name: str, lowered: str) -> AlgorithmProfile | None:
    if not pqc.is_pq_kem(name):
        return None
    parameters = pqc.pq_kem_category(name)
    parameter_set, level = parameters if parameters is not None else (None, None)
    classical_level = next(
        (
            strength
            for _standalone, hybrid, _curve, strength in _CLASSICAL_KEX_CURVES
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


def curve_strength(curve: str | None) -> int | None:
    """Reuse the reviewed classical strengths for catalog and observed curve names."""
    return next((bits for _, _, label, bits in _CLASSICAL_KEX_CURVES if label == curve), None)


def classify_named_kex(protocol: Protocol, namespace: str, name: str) -> AlgorithmProfile | None:
    """Use the declared roles for catalog hybrids. Other names retain structural classification."""
    parts = dict(builtin_catalog().resolve_components(protocol, namespace, name))
    classical = parts.get(ComponentRole.TRADITIONAL_COMPONENT)
    kem = parts.get(ComponentRole.POST_QUANTUM_COMPONENT)
    if classical is None or kem is None:
        return classify_key_exchange(name)
    return AlgorithmProfile(
        "kem",
        kem.facts.nist_quantum_security_level,
        parameter_set_identifier=kem.facts.parameter_set_identifier,
        classical_security_level=curve_strength(classical.facts.curve),
        is_hybrid=True,
        family="KEM",
    )


def _ike_ecp_profile(name: str) -> AlgorithmProfile | None:
    """Resolve the exact IKE spelling and reuse the reviewed classical curve strengths."""
    algorithm = builtin_catalog().resolve_algorithm("ike.ecp-name", name)
    if algorithm is None or algorithm.facts.primitive is None or algorithm.facts.curve is None:
        return None
    curve = algorithm.facts.curve
    strength = curve_strength(curve)
    return AlgorithmProfile(
        algorithm.facts.primitive.value,
        0,
        curve=curve,
        classical_security_level=strength,
        family="EC",
    )


def _classify_classical_kex(lowered: str) -> AlgorithmProfile | None:
    # RFC 9846 §4.3.7 and RFC 7919 Appendix A. Read a modulus size only from
    # a registered group. RFC 5480 §2.1.1.1 identifies the named curve aliases.
    if lowered.startswith("ecp"):
        return _ike_ecp_profile(lowered)
    registered = tls_group_name(lowered)
    if registered and registered.startswith("ffdhe"):
        return _finite_field_profile(int(registered.removeprefix("ffdhe")))
    for standalone, _hybrid, curve, classical_level in _CLASSICAL_KEX_CURVES:
        if standalone.search(registered or lowered):
            return AlgorithmProfile(
                "key-agree",
                0,
                curve=curve,
                classical_security_level=classical_level,
                family="EC",
            )
    return None


# IANA IKE group names as printed by ike-scan. Only explicit MODP labels
# carry a size. An opaque transform number alone is not a key measurement.
_MODP_NAMES = {
    alias: bits
    for bits in (768, 1024, 1536, 2048, 3072, 4096, 6144, 8192)
    for alias in (f"modp{bits}", f"{bits}-bit_modp_group")
}


def modp_group_bits(name: str) -> int | None:
    """Return the named IKE MODP group's modulus length, if known."""
    return _MODP_NAMES.get(name.casefold())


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
    classical_level = next(
        (level for pattern, level in _CLASSICAL_SIGNATURE_STRENGTHS if pattern.search(lowered)),
        None,
    )
    return AlgorithmProfile("signature", 0, classical_security_level=classical_level, family=family)


def _classical_signature_family(lowered: str) -> str | None:
    """Recognize canonical signature spellings without accepting vendor substrings."""
    for exact, prefixes, family in _CLASSICAL_SIGNATURE_FAMILY_RULES:
        if lowered in exact or lowered.startswith(prefixes):
            return family
    if lowered.startswith(("sha", "md")) and "withrsa" in lowered:
        return "RSA"
    return None
