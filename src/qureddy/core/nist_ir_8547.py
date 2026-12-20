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
_TRANSITION_ROWS = {
    ("signature", "ECDSA"): ("ECDSA", 112, "Table 2"),
    ("signature", "EdDSA"): ("EdDSA", 128, "Table 2"),
    ("signature", "RSA"): ("RSA", 112, "Table 2"),
    ("pke", "RSA"): ("RSA", 112, "Table 4"),
    ("key-agree", "EC"): ("ECDH-MQV", 112, "Table 4"),
    ("key-agree", "FFDH"): ("DH-MQV", 112, "Table 4"),
}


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
    """Match only families identified by the canonical algorithm classifier."""
    profile = (
        classify_signature_algorithm(name)
        if primitive == "signature"
        else classify_key_exchange(name)
    )
    if profile is None or profile.primitive != primitive or not profile.family or profile.is_hybrid:
        return None
    return _TRANSITION_ROWS.get((primitive, profile.family))
