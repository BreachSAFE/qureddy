# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Source-qualified transition facts from the final NIST IR 8547."""

from __future__ import annotations

from typing import NamedTuple

from qureddy.core.algorithm_profile import classify_key_exchange, classify_signature_algorithm

NIST_IR_8547_FINAL_SOURCE = "https://doi.org/10.6028/NIST.IR.8547"
NIST_IR_8547_FINAL_RELEASE = "NIST IR 8547 Final (2026-10-27)"
NIST_IR_8547_DRAFT_SOURCE = "https://doi.org/10.6028/NIST.IR.8547.ipd"
NIST_IR_8547_DRAFT_RELEASE = "NIST IR 8547 Initial Public Draft (2024-11-12)"
NIST_IR_8547_SCHEDULE = "deprecated-after-2030;disallowed-after-2035"
NIST_IR_8547_SCOPE = "NIST standards and guidelines; quantum-vulnerable public-key algorithms"
_SIGNATURE_FAMILY_PATTERNS = (
    ({"ecdsa"}, ("ecdsa_", "ecdsa-"), ("ECDSA", 112, "Table 2")),
    ({"eddsa", "ed25519", "ed448"}, ("eddsa-", "eddsa_"), ("EdDSA", 128, "Table 2")),
    (
        {"rsa", "rsae", "rsassa", "rsaencryption"},
        ("rsa-", "rsa_", "rsassa-", "rsassa_", "ssh-rsa"),
        ("RSA", 112, "Table 2"),
    ),
)


class NistIr8547Transition(NamedTuple):
    """One applicable, source-qualified IR 8547 transition schedule."""

    family: str
    minimum_classical_security_level: int
    source_locator: str
    schedule: str = NIST_IR_8547_SCHEDULE
    source: str = NIST_IR_8547_FINAL_SOURCE
    source_release: str = NIST_IR_8547_FINAL_RELEASE
    source_status: str = "final"
    draft_source: str = NIST_IR_8547_DRAFT_SOURCE
    draft_release: str = NIST_IR_8547_DRAFT_RELEASE
    draft_status: str = "superseded-by-final"
    scope: str = NIST_IR_8547_SCOPE


def transition_for_algorithm(
    name: str, primitive: str | None, classical_security_level: int | None
) -> NistIr8547Transition | None:
    """Return an IR 8547 schedule only for a qualifying standalone algorithm.

    IR 8547 Tables 2 and 4 cover named quantum-vulnerable public-key families at
    stated classical-strength thresholds. This helper deliberately does not turn
    the schedule into a current approval or organizational deadline, and does not
    classify composite/hybrid constructions or unmeasured RSA/DH strengths.
    """
    if primitive is None or classical_security_level is None:
        return None
    family = _family_for(primitive, name)
    if family is None:
        return None
    family_name, minimum, locator = family
    if classical_security_level < minimum:
        return None
    return NistIr8547Transition(family_name, minimum, locator)


def _family_for(primitive: str, name: str) -> tuple[str, int, str] | None:
    """Resolve an IR 8547 table row without treating an unlisted family as covered."""
    lowered = name.casefold()
    if primitive == "signature":
        return _classified_signature_family(name, lowered)
    if primitive == "pke":
        return _classified_pke_family(name)
    if primitive == "key-agree":
        return _classified_key_agreement_family(name, lowered)
    return None


def _classified_signature_family(name: str, lowered: str) -> tuple[str, int, str] | None:
    """Require the existing signature classifier before applying strict family matching."""
    profile = classify_signature_algorithm(name)
    return (
        _signature_family(lowered)
        if profile is not None and profile.primitive == "signature"
        else None
    )


def _classified_pke_family(name: str) -> tuple[str, int, str] | None:
    """Require the existing key-exchange classifier before labeling RSA PKE."""
    profile = classify_key_exchange(name)
    return ("RSA", 112, "Table 4") if profile is not None and profile.primitive == "pke" else None


def _classified_key_agreement_family(name: str, lowered: str) -> tuple[str, int, str] | None:
    """Require the existing key-exchange classifier before labeling a KEX family."""
    profile = classify_key_exchange(name)
    return (
        _key_agreement_family(lowered)
        if profile is not None and profile.primitive == "key-agree"
        else None
    )


def _signature_family(name: str) -> tuple[str, int, str] | None:
    """Resolve one of the IR 8547 Table 2 signature families."""
    for exact, prefixes, family in _SIGNATURE_FAMILY_PATTERNS:
        if name in exact or name.startswith(prefixes):
            return family
    if name.startswith(("sha", "md")) and "withrsa" in name:
        return "RSA", 112, "Table 2"
    return None


def _key_agreement_family(name: str) -> tuple[str, int, str] | None:
    """Resolve one of the IR 8547 Table 4 key-establishment families."""
    if name in {"secp256r1", "secp384r1", "secp521r1", "prime256v1"} or name.startswith(
        ("x25519", "curve25519", "x448", "nistp", "ecdh")
    ):
        return "ECDH-MQV", 112, "Table 4"
    if name.startswith("diffie-hellman") or name in {"dh", "dhe", "mqv"}:
        return "DH-MQV", 112, "Table 4"
    return None
