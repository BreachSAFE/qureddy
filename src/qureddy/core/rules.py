# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Rule metadata loader for externalized CWE, CVSS, and description mappings.

Loads registry.json once and caches it. Lookup chain:
  rules[rule_id].description → cwe[rules[rule_id].cwe].description → default.description
"""

from __future__ import annotations

import json
from functools import cache
from importlib import resources
from typing import Any


@cache
def _load_rules() -> dict[str, Any]:
    """Load and cache registry.json from package data."""
    with resources.files("qureddy.data").joinpath("registry.json").open() as f:
        return json.load(f)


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

    # 1. Rule-specific description
    if rule and rule.get("description"):
        return rule["description"]

    # 2. CWE-level description
    if rule and rule.get("cwe"):
        cwe = data.get("cwe", {}).get(rule["cwe"])
        if cwe and cwe.get("description"):
            return cwe["description"]

    # 3. Default description
    return data.get("default", {}).get("description", "Review for crypto-agility gaps.")


# Keep backward-compatible alias
impact_for_rule = description_for_rule


def cwe_name(cwe_id: str) -> str | None:
    """Return display name for a CWE ID."""
    data = _load_rules()
    cwe = data.get("cwe", {}).get(cwe_id)
    return cwe.get("name") if cwe else None
