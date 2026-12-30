# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Canonical summary → CBOM grade, factor citations, email policy and delivery assessments.

Read the property list before indexing. Repeated names are valid for other CycloneDX
properties, but a repeated score or evidence link makes the assessment ambiguous.
"""

from __future__ import annotations

from typing import Any

from scripts.bundle_json import read_object, same_json

from qureddy.core.dns import DNSObservation

_SCAN = "qureddy:scan."
_POLICY = "qureddy:email.policy_score"
_EVIDENCE = "qureddy:email.evidence/"
_DNS = "qureddy:dns.evidence/"
_DNS_FACTORS = "qureddy:dns.policy_factors"
_DELIVERY = ".delivery_score"


def _score_property(name: str) -> bool:
    """Only scan-level, policy and per-delivery fields mirror the canonical summary."""
    if name.startswith(_EVIDENCE):
        return name.endswith((".id", _DELIVERY))
    return name in (_POLICY, _DNS_FACTORS) or name.startswith((f"{_SCAN}quscore", _DNS))


def _properties(cbom: dict[str, Any]) -> dict[str, str]:
    """Retain only single-valued score properties and their delivery join keys."""
    metadata = cbom.get("metadata")
    rows = metadata.get("properties") if isinstance(metadata, dict) else None
    if not isinstance(rows, list):
        raise ValueError("scan.cdx.json: missing metadata.properties")
    properties: dict[str, str] = {}
    for row in rows:
        if not isinstance(row, dict) or not isinstance(name := row.get("name"), str):
            raise ValueError("scan.cdx.json: malformed metadata property")
        if not _score_property(name):
            continue
        if name in properties:
            raise ValueError(f"scan.cdx.json: duplicate score property {name}")
        value = row.get("value")
        if not isinstance(value, str) or not value:
            raise ValueError(f"scan.cdx.json: invalid score property {name}")
        properties[name] = value
    return properties


def _email_details(score: dict[str, Any]) -> dict[str, str]:
    """A zero-point check must survive. An unmeasured check has no point property."""
    fields = {}
    for name in (
        "transport",
        "peer_validation",
        "smtp_tls_points",
        "peer_points",
        "signature_points",
        "dkim_points",
    ):
        if (value := score.get(name)) is not None:
            fields[f"quscore_{name}"] = str(value)
    for name in ("dkim", "policy_gaps"):
        if items := score.get(name):
            if not isinstance(items, list) or not all(isinstance(item, str) for item in items):
                raise ValueError(f"scan.json: malformed quscore.{name}")
            fields[f"quscore_{name}"] = ",".join(items)
    return fields


def _dns_details(score: dict[str, Any]) -> dict[str, str]:
    """Bind each measured control to one unit count, retaining any unresolved controls."""
    fields = {"quscore_units": str(score["units"]), "quscore_budget": str(score["budget"])}
    fields.update(
        quscore_publication=score["publication"],
        quscore_coverage=score["coverage"],
        quscore_readiness=score["readiness_scope"],
    )
    if score["gaps"]:
        fields["quscore_gaps"] = ",".join(score["gaps"])
    if (maximum := score.get("completion_max")) is not None:
        fields["quscore_completion_max"] = str(maximum)
    for factor in score["factors"]:
        fields[f"quscore_{factor['category']}_units"] = str(factor["points"])
    return fields


def _primary(summary: dict[str, Any]) -> dict[str, str]:
    """Compare published values independently of the scorer and its metadata emitter."""
    fields: dict[str, str] = {}
    reason = summary.get("quscore_reason")
    if reason:
        fields.update(quscore_reason=reason, quscore_status="insufficient")
    score = summary.get("quscore")
    if score is None:
        return fields
    if not isinstance(score, dict) or not isinstance(method := score.get("method"), str):
        raise ValueError("scan.json: malformed quscore")
    fields.update(
        quscore_method=method,
        quscore_scope=score["scope"],
        quscore_status=score.get("status", "limited" if reason else "assessed"),
    )
    if method in ("email-v2", "email-policy-v3"):
        fields.update(_email_details(score))
    elif method == "dns-policy-v2":
        fields.update(_dns_details(score))
    elif method == "certificate-v2":
        fields["quscore_purpose"] = score["purpose"]
        if (ceiling := score.get("ceiling")) is not None:
            fields["quscore_ceiling"] = str(ceiling)
        for factor in score["factors"]:
            fields[f"quscore_{factor['category']}_points"] = str(factor["points"])
    if (number := score.get("score")) is not None:
        fields.update(
            quscore=str(number),
            quscore_direction="higher_is_better",
            quscore_min="300",
            quscore_max="850",
        )
        if (rating := score.get("rating")) is not None:
            fields["quscore_rating"] = rating
    return fields


def _delivery_scores(properties: dict[str, str]) -> dict[str, dict[str, Any]]:
    """Bind each embedded score to its evidence ID, regardless of property ordering."""
    deliveries: dict[str, dict[str, Any]] = {}
    for name, value in properties.items():
        if not name.endswith(_DELIVERY):
            continue
        owner = name.removesuffix(_DELIVERY)
        ref = properties.get(f"{owner}.id")
        if not ref or ref in deliveries:
            raise ValueError("scan.cdx.json: missing or duplicate delivery_score reference")
        deliveries[ref] = read_object(value, f"scan.cdx.json: {name}")
    return deliveries


def _dns_evidence(properties: dict[str, str], evidence: list[dict[str, Any]]) -> None:
    """Keep every observation paired with its source even for a zero-finding inventory."""
    actual = {k: v for k, v in properties.items() if k.startswith(_DNS)}
    for index, row in enumerate(evidence):
        prefix = f"{_DNS}{index:04d}"
        if actual.pop(f"{prefix}.id", None) != row["id"]:
            raise ValueError("scan.cdx.json: DNS evidence identity drift")
        name = f"{prefix}.dns"
        observation = read_object(actual.pop(name, ""), f"scan.cdx.json: {name}")
        expected = DNSObservation.model_validate(row["dns"])
        if not same_json(observation, expected.model_dump(mode="json", exclude_none=True)):
            raise ValueError("scan.cdx.json: DNS observation differs from scan.json")
    if actual:
        raise ValueError("scan.cdx.json: unexpected DNS evidence")


def _evidence_refs(canonical: dict[str, Any]) -> dict[str, str]:
    return {row["id"]: f"evidence/{i:04d}" for i, row in enumerate(canonical["evidence"])}


def _check_factors(canonical: dict[str, Any], primary: str | None, dns: str | None) -> None:
    """Direct DNS cites native IDs. Other scopes cite the corresponding CBOM occurrences."""
    score = canonical["summary"].get("quscore") or {}
    factors = score.get("factors")
    if score.get("scope") == "dns":
        raw, other = dns, primary
    else:
        raw, other = primary, dns
        if factors:
            refs = _evidence_refs(canonical)
            factors = [
                row | {"source": refs[row["source"]]} if row.get("source") is not None else row
                for row in factors
            ]
        else:
            factors = None
    embedded = read_object(raw, "scan.cdx.json: score factors") if raw is not None else None
    expected = {"factors": factors} if factors is not None else None
    if other is not None or not same_json(embedded, expected):
        raise ValueError("scan.cdx.json: QuScore factors differ from scan.json")


def validate_cbom_scores(
    cbom: dict[str, Any], canonical: dict[str, Any], *, tls: dict[str, str] | None = None
) -> None:
    """Reject score drift at the scan, publisher or individual delivery boundary."""
    summary = canonical["summary"]
    properties = _properties(cbom)
    if canonical["scan"]["scanner_name"] == "dns":
        _dns_evidence(properties, canonical["evidence"])
    actual = {
        key.removeprefix(_SCAN): value for key, value in properties.items() if key.startswith(_SCAN)
    }
    expected = _primary(summary)
    if tls:
        expected.update({f"quscore_{key}": value for key, value in tls.items()})
        if source := tls.get("fallback_source"):
            expected["quscore_fallback_source"] = _evidence_refs(canonical)[source]
    _check_factors(canonical, actual.pop("quscore_factors", None), properties.get(_DNS_FACTORS))
    for key in sorted(expected.keys() | actual.keys()):
        if key not in expected or key not in actual or actual[key] != expected[key]:
            raise ValueError(f"scan.cdx.json: CBOM summary field drift: {key}")
    policy = properties.get(_POLICY)
    embedded = read_object(policy, f"scan.cdx.json: {_POLICY}") if policy else None
    if not same_json(embedded, summary.get("policy_score")):
        raise ValueError("scan.cdx.json: CBOM policy_score differs from scan.json")
    if not same_json(_delivery_scores(properties), summary.get("delivery_scores", {})):
        raise ValueError("scan.cdx.json: CBOM delivery_scores differ from scan.json")
