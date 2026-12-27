# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Load stable rule metadata and project guidance onto newly captured findings.

Loads registry.json once and caches it. Lookup chain:
  rules[rule_id].description → cwe[rules[rule_id].cwe].description → default.description
"""

from __future__ import annotations

import json
from functools import cache
from importlib import resources
from typing import TYPE_CHECKING, Any

from qureddy.core.vocabulary import ObservationType, Readiness

if TYPE_CHECKING:
    from qureddy.core.models import Finding

# SMTP findings can carry TLS evidence. Scope by the final rule, never by protocol.
_GUIDED_RULES = (
    "tls.classical.",
    "tls.hybrid.",
    "tls.legacy.",
    "tls.pq.",
    "tls.transport.",
    "ike.",
    "ssh.",
    "wallet.",
)
_CERTIFICATE_RULES = frozenset({"wallet.chain.pki", "wallet.indexer.certificate"})
_WALLET_COVERAGE = frozenset(
    {"wallet.scan.coverage", "wallet.key.p2pk_sibling", "wallet.owner.keys"}
)


@cache
def _load_rules() -> dict[str, Any]:
    """Load and cache registry.json from package data."""
    with resources.files("qureddy.data").joinpath("registry.json").open(encoding="utf-8") as f:
        data: dict[str, Any] = json.load(f)
    return data


def cwe_ids_for_rule(rule_id: str) -> tuple[str, ...]:
    """Return CWE IDs for a rule, or empty tuple if unmapped."""
    data = _load_rules()
    rule = data.get("rules", {}).get(rule_id)
    if rule and rule.get("cwe"):
        return (rule["cwe"],)
    return ()


def cvss_for_cwe(cwe_id: str) -> tuple[float, str] | None:
    """Return (cvss_score, cvss_metrics) for a CWE, or None if unmapped."""
    data = _load_rules()
    cwe = data.get("cwe", {}).get(cwe_id)
    if cwe and cwe.get("cvss_score") is not None:
        return (cwe["cvss_score"], cwe.get("cvss_metrics", ""))
    return None


def description_for_rule(rule_id: str) -> str:
    """Return description for a rule, with fallback chain.

    Lookup: rules[rule_id].description → cwe[cwe_id].description → default.description
    """
    data = _load_rules()
    rule = data.get("rules", {}).get(rule_id)

    if rule and isinstance(text := rule.get("description"), str) and text:
        return text
    cwe = data.get("cwe", {}).get(rule.get("cwe"), {}) if rule else {}
    if isinstance(text := cwe.get("description"), str) and text:
        return text
    return str(data.get("default", {}).get("description", "Review for crypto-agility gaps."))


def _action_applies(finding: Finding, observation: ObservationType) -> bool:
    """Keep wallet advice tied to the original assessment, including unmeasured outcomes."""
    if not finding.rule_id.startswith("wallet."):
        return True
    if observation in {ObservationType.NOT_TESTABLE, ObservationType.NO_RESPONSE}:
        return finding.rule_id in _WALLET_COVERAGE
    if finding.rule_id == "wallet.key.published":
        return finding.readiness is Readiness.QUANTUM_VULNERABLE
    if finding.rule_id == "wallet.nonce.reuse":
        return finding.readiness is Readiness.CLASSICALLY_WEAK
    # The network is decoded locally. The provider-specific action requires another source.
    return finding.rule_id != "wallet.network"


def guidance_fields(finding: Finding, observation: ObservationType) -> dict[str, object]:
    """Merge citations in order and fill absent guidance once the final rule is known."""
    key = finding.rule_id
    if finding.finding_hash or key in _CERTIFICATE_RULES:
        return {}
    if not key.startswith(_GUIDED_RULES):
        return {}
    rule = _load_rules()["rules"].get(key)
    if rule is None:
        return {}
    links = rule.get("references")
    if not isinstance(links, list) or not links:
        raise ValueError(f"Missing references for {key}")
    if not all(isinstance(link, str) and link.strip() for link in links):
        raise ValueError(f"Invalid references for {key}")
    fields: dict[str, object] = {"references": tuple(dict.fromkeys((*finding.references, *links)))}
    if not finding.remediation and _action_applies(finding, observation):
        action = rule.get("remediation")
        if not isinstance(action, str) or not action.strip():
            raise ValueError(f"Invalid remediation for {key}")
        fields["remediation"] = action
    return fields


def cwe_name(cwe_id: str) -> str | None:
    """Return display name for a CWE ID."""
    data = _load_rules()
    cwe = data.get("cwe", {}).get(cwe_id)
    name = cwe.get("name") if cwe else None
    return name if isinstance(name, str) else None
