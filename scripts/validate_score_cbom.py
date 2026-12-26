# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Canonical summary → flat CBOM grade + embedded policy and delivery assessments.

Read the property list before indexing. Repeated names are valid for other CycloneDX
properties, but a repeated score or evidence link makes the assessment ambiguous.
"""

from __future__ import annotations

from typing import Any

from scripts.bundle_json import read_object, same_json

_SCAN = "qureddy:scan."
_POLICY = "qureddy:email.policy_score"
_EVIDENCE = "qureddy:email.evidence/"
_DELIVERY = ".delivery_score"


def _score_property(name: str) -> bool:
    """Only scan-level, policy and per-delivery fields mirror the canonical summary."""
    if name.startswith(_EVIDENCE):
        return name.endswith((".id", _DELIVERY))
    return name == _POLICY or name.startswith(f"{_SCAN}quscore")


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
    # Endpoint scope is the only default elided by the native JSON contract.
    fields.update(
        quscore_method=method,
        quscore_scope=score.get("scope", "endpoint"),
        quscore_status=score.get("status", "limited" if reason else "assessed"),
    )
    if method in ("email-v2", "email-policy-v3"):
        fields.update(_email_details(score))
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


def validate_cbom_scores(cbom: dict[str, Any], summary: dict[str, Any]) -> None:
    """Reject score drift at the scan, publisher or individual delivery boundary."""
    properties = _properties(cbom)
    actual = {
        key.removeprefix(_SCAN): value for key, value in properties.items() if key.startswith(_SCAN)
    }
    expected = _primary(summary)
    for key in sorted(expected.keys() | actual.keys()):
        if key not in expected or key not in actual or actual[key] != expected[key]:
            raise ValueError(f"scan.cdx.json: CBOM summary field drift: {key}")
    policy = properties.get(_POLICY)
    embedded = read_object(policy, f"scan.cdx.json: {_POLICY}") if policy else None
    if not same_json(embedded, summary.get("policy_score")):
        raise ValueError("scan.cdx.json: CBOM policy_score differs from scan.json")
    if not same_json(_delivery_scores(properties), summary.get("delivery_scores", {})):
        raise ValueError("scan.cdx.json: CBOM delivery_scores differ from scan.json")
