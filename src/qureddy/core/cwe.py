# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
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
    impact: str | None = None


_CWE_BY_RULE_ID = MappingProxyType(
    {
        # Broken or obsolete cryptographic algorithms/protocols.
        "tls.transport.weak": ("CWE-327",),
        "tls.legacy.protocol_offered": ("CWE-757",),
        "tls.cert.weak_signature_algorithm": ("CWE-328",),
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
        "CWE-326": CWEInfo(
            "CWE-326",
            "Inadequate Encryption Strength",
            "Insufficient key strength may not resist sustained cryptanalytic or brute-force "
            "attacks over the data's protection lifetime. NIST SP 800-57 recommends minimum "
            "key sizes based on security strength requirements. Consider crypto-agile key "
            "management to accommodate future strength requirements.",
        ),
        "CWE-327": CWEInfo(
            "CWE-327",
            "Use of a Broken or Risky Cryptographic Algorithm",
            "Attackers may exploit known cryptographic weaknesses to decrypt sensitive "
            "communications or forge authentication. NIST IR 8547 and SP 800-131A have "
            "deprecated or disallowed these algorithms. Adopt crypto-agile architectures "
            "to enable seamless migration as standards evolve.",
        ),
        "CWE-328": CWEInfo(
            "CWE-328",
            "Reversible One-Way Hash",
            "Weak hash algorithms may enable signature forgery or certificate impersonation. "
            "NIST has deprecated SHA-1 for digital signatures and plans full retirement by "
            "2030. Transition to approved algorithms (SHA-256+) with crypto-agile certificate "
            "practices to maintain trust chain integrity.",
        ),
        "CWE-757": CWEInfo(
            "CWE-757",
            "Selection of Less-Secure Algorithm During Negotiation",
            "Protocol downgrade allows attackers to force weaker cryptography than the server "
            "supports, bypassing intended security controls. Per NIST guidance on algorithm "
            "negotiation, systems should enforce minimum cryptographic baselines and implement "
            "crypto-agile configurations that prioritize stronger alternatives.",
        ),
    }
)

# CVSS 3.1 scores mapped to CWE IDs for automatic hydration.
# These are conservative base scores for cryptographic weaknesses.
_CVSS_BY_CWE_ID = MappingProxyType(
    {
        # CWE-327: Use of Broken Crypto - High confidentiality impact (read all data)
        "CWE-327": (6.2, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
        # CWE-757: Downgrade - Medium confidentiality+integrity impact
        "CWE-757": (5.7, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"),
        # CWE-326: Inadequate Encryption Strength - Medium confidentiality impact
        "CWE-326": (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
        # CWE-328: Weak Hash - Medium integrity impact
        "CWE-328": (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N"),
    }
)


def cvss_for_cwe(cwe_id: str) -> tuple[float, str] | None:
    """Return (cvss_score, cvss_metrics) tuple for a CWE, or None if unmapped."""
    return _CVSS_BY_CWE_ID.get(cwe_id)


def cwe_ids_for_rule(rule_id: str) -> tuple[str, ...]:
    """Return authoritative CWE IDs for a rule, or empty for no mapping."""
    return _CWE_BY_RULE_ID.get(rule_id, ())


def cwe_info_for_id(cwe_id: str) -> CWEInfo | None:
    """Return display metadata for a known CWE ID."""
    return _CWE_INFO_BY_ID.get(cwe_id)


# Default impact statement for informational findings without a CWE classification.
DEFAULT_CRYPTO_IMPACT = (
    "Cryptographic configuration observations may indicate readiness gaps as NIST "
    "accelerates post-quantum migration timelines (IR 8547). Crypto-agile architectures "
    "simplify future transitions and reduce remediation urgency."
)


def impact_for_cwe(cwe_id: str) -> str | None:
    """Return impact statement for a CWE, or None if unmapped."""
    info = _CWE_INFO_BY_ID.get(cwe_id)
    return info.impact if info else None
