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

Rule metadata is externalized in data/rules.json and loaded by core/rules.py.
"""

from __future__ import annotations

from dataclasses import dataclass

from qureddy.core import rules as _rules


@dataclass(frozen=True, slots=True)
class CWEInfo:
    """Stable display metadata for a CWE already assigned to a rule."""

    identifier: str
    name: str
    impact: str | None = None


def cvss_for_cwe(cwe_id: str) -> tuple[float, str] | None:
    """Return (cvss_score, cvss_metrics) tuple for a CWE, or None if unmapped."""
    return _rules.cvss_for_cwe(cwe_id)


def cwe_ids_for_rule(rule_id: str) -> tuple[str, ...]:
    """Return authoritative CWE IDs for a rule, or empty for no mapping."""
    return _rules.cwe_ids_for_rule(rule_id)


def cwe_info_for_id(cwe_id: str) -> CWEInfo | None:
    """Return display metadata for a known CWE ID."""
    name = _rules.cwe_name(cwe_id)
    if name is None:
        return None
    return CWEInfo(identifier=cwe_id, name=name)


# Default impact statement for informational findings without a CWE classification.
DEFAULT_CRYPTO_IMPACT = (
    "Cryptographic configuration observations may indicate readiness gaps as NIST "
    "accelerates post-quantum migration timelines (IR 8547). Crypto-agile architectures "
    "simplify future transitions and reduce remediation urgency."
)


def description_for_cwe(cwe_id: str) -> str | None:
    """Return description for a CWE, or None if unmapped.

    Note: For rule-specific descriptions, use rules.description_for_rule(rule_id) instead.
    This function is kept for backward compatibility.
    """
    data = _rules._load_rules()
    cwe = data.get("cwe", {}).get(cwe_id)
    return cwe.get("description") if cwe else None


# Keep backward-compatible alias
impact_for_cwe = description_for_cwe
