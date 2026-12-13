# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Conservative CWE classifications for actionable QuReddy findings.

The scanner observes protocol configuration; it does not prove exploitation.
Only findings whose rule expresses a documented cryptographic weakness are
classified. Informational observations and unknown probe outcomes stay
unclassified instead of receiving a speculative CWE.

    rule_id ──▶ immutable CWE mapping ──▶ Finding.cwe_ids
                                      ├─▶ JSON / JSONL
                                      ├─▶ Rich
                                      └─▶ CBOM annotation text
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType


@dataclass(frozen=True, slots=True)
class CWEInfo:
    """Stable display metadata for a CWE already assigned to a rule."""

    identifier: str
    name: str


_CWE_BY_RULE_ID = MappingProxyType(
    {
        # Broken or obsolete cryptographic algorithms/protocols.
        "tls.transport.weak": ("CWE-327",),
        "tls.legacy.protocol_offered": ("CWE-757",),
        "tls.cert.weak_signature_algorithm": ("CWE-328",),
        "tls.cert.expired": ("CWE-298",),
        "ssh.kex.weak": ("CWE-327",),
        "ssh.hostkey.weak": ("CWE-327",),
        "ssh.transport.weak": ("CWE-327",),
        "ike.transport.prohibited": ("CWE-327",),
        "ike.transport.legacy_3des": ("CWE-327",),
        # A measured choice of a weaker negotiated alternative.
        "tls.hybrid.downgraded_to_classical": ("CWE-757",),
        "ssh.kex.classical_alternative": ("CWE-757",),
        # Explicitly inadequate finite-field/DH strength.
        "ike.dh.weak": ("CWE-326",),
    }
)

_CWE_INFO_BY_ID = MappingProxyType(
    {
        "CWE-298": CWEInfo("CWE-298", "Improper Validation of Certificate Expiration"),
        "CWE-326": CWEInfo("CWE-326", "Inadequate Encryption Strength"),
        "CWE-327": CWEInfo("CWE-327", "Use of a Broken or Risky Cryptographic Algorithm"),
        "CWE-328": CWEInfo("CWE-328", "Reversible One-Way Hash"),
        "CWE-757": CWEInfo("CWE-757", "Selection of Less-Secure Algorithm During Negotiation"),
    }
)


def cwe_ids_for_rule(rule_id: str) -> tuple[str, ...]:
    """Return authoritative CWE IDs for a rule, or empty for no mapping."""
    return _CWE_BY_RULE_ID.get(rule_id, ())


def cwe_info_for_id(cwe_id: str) -> CWEInfo | None:
    """Return display metadata for a known CWE ID."""
    return _CWE_INFO_BY_ID.get(cwe_id)
