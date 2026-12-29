# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Load stable rule metadata and project guidance onto newly captured findings.

Registry ID + field + named evidence → single-line finding text.
Loads registry.json once and caches it. Lookup chain:
  rules[rule_id].description → cwe[rules[rule_id].cwe].description → default.description
"""

from __future__ import annotations

import json
import re
from functools import cache
from importlib import resources
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from qureddy.core.models import Finding

# DNS and email own their wording, including certificates on SMTP assets.
_SCANNER_WORDING = frozenset({"dns", "email"})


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


def rule_text(rule_id: str, field: str, *, outcome: str | None = None, **values: str) -> str:
    """Substitute only the declared slots, without interpreting evidence as a template."""
    rule = _load_rules()["rules"].get(rule_id, {})
    if outcome is not None:
        rule = rule.get("outcomes", {}).get(outcome, {})
    text = rule.get(field)
    if not isinstance(text, str) or not text.strip() or "\n" in text or "\r" in text:
        raise ValueError(f"Invalid registry text for {rule_id}.{field}")
    slot = r"\{([a-z_]+)\}"
    literal = re.sub(slot, "", text)
    if "{" in literal or "}" in literal or set(re.findall(slot, text)) != values.keys():
        raise ValueError(f"Invalid registry slots for {rule_id}.{field}")
    return re.sub(slot, lambda match: values[match[1]], text)


def _merge_text(observed: str | None, guidance: str) -> str:
    """Keep scanner detail intact and append only distinct registry sentences."""
    if not observed:
        return guidance
    boundary = r"(?<=[.!?])\s+(?=[A-Z])"
    seen = {" ".join(part.split()) for part in re.split(boundary, observed.strip())}
    parts = [observed]
    for sentence in re.split(boundary, guidance.strip()):
        key = " ".join(sentence.split())
        if key and key not in seen:
            parts.append(sentence)
            seen.add(key)
    return " ".join(parts)


def guidance_fields(finding: Finding, *, asset_protocol: str) -> dict[str, object]:
    """Merge citations for every registered rule before deciding who owns the wording."""
    key = finding.rule_id
    rule = _load_rules()["rules"].get(key)
    if rule is None:
        return {}
    links = rule.get("references", [])
    if not isinstance(links, list) or not all(
        isinstance(link, str) and link.strip() for link in links
    ):
        raise ValueError(f"Invalid references for {key}")
    fields: dict[str, object] = {
        "references": tuple(dict.fromkeys(link.strip() for link in (*finding.references, *links))),
    }
    if finding.finding_hash:
        return fields
    # Mail scanners own measured detail and can select a more specific action.
    if key.startswith("email.") and "remediation" in rule and not finding.remediation:
        fields["remediation"] = rule_text(key, "remediation")
    if key.partition(".")[0] in _SCANNER_WORDING:
        return fields
    if asset_protocol in _SCANNER_WORDING:
        return fields
    if not links:
        raise ValueError(f"Missing references for {key}")
    action = rule.get("remediation")
    if not isinstance(action, str) or not action.strip():
        raise ValueError(f"Invalid remediation for {key}")
    fields["description"] = _merge_text(finding.description, description_for_rule(key))
    fields["remediation"] = _merge_text(finding.remediation, action)
    return fields


def cwe_name(cwe_id: str) -> str | None:
    """Return display name for a CWE ID."""
    data = _load_rules()
    cwe = data.get("cwe", {}).get(cwe_id)
    name = cwe.get("name") if cwe else None
    return name if isinstance(name, str) else None
