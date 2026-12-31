# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""DNS factors and email scores → domain metadata with source IDs.

DNS and email evidence → redacted observations and shared cryptographic assets.

A repeated algorithm can belong to deliveries with different grades. Preserve
each score with its original context and its linked evidence IDs.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from typing import TYPE_CHECKING

from cyclonedx.model import Property

from qureddy.core.crypto_catalog import Protocol
from qureddy.core.crypto_catalog.builtin import builtin_catalog
from qureddy.core.dns_score import DNS_POLICY, DNSScore
from qureddy.core.email import DKIMSignature, PostmasterReport
from qureddy.core.email_policy import DeliveryContext
from qureddy.core.email_scope import (
    observed_arc,
    smtp_endpoint_id,
    verified_smtp_leaf,
    verified_smtp_session,
)
from qureddy.core.email_sts import STSObservation
from qureddy.core.rules import rule_text
from qureddy.output.cbom_assets import add_algorithm_component, algorithm_ref
from qureddy.output.cbom_components import signature_algorithm_properties
from qureddy.output.cbom_dns import add_dns_components
from qureddy.output.cbom_findings import _stable_evidence_keys
from qureddy.output.cbom_public_key import add_public_key_material

if TYPE_CHECKING:
    from cyclonedx.model.bom import Bom

    from qureddy.core.email_arc import ARCObservation
    from qureddy.core.models import Evidence, ScanResult


def add_domain_components(
    bom: Bom, result: ScanResult, provides_edges: dict[str, list[str]]
) -> None:
    """Keep per-signature data under its evidence key, never on a shared algorithm."""
    if result.target.scheme not in {"dns", "email"}:
        return
    _add_domain_scores(bom, result)
    for field, value in smtp_algorithms(result).items():
        bom.metadata.properties.add(Property(name=f"qureddy:email.smtp.{field}", value=value))
    refs = _stable_evidence_keys(result)
    strengths: dict[str, set[int | None]] = defaultdict(set)
    keys: dict[str, DKIMSignature] = {}
    for item in result.evidence:
        prefix = f"qureddy:{result.target.scheme}.{refs[item.id]}"
        _add_evidence_metadata(bom, result, prefix, item)
        data = item.email
        if isinstance(data, PostmasterReport):
            bom.metadata.properties.add(
                Property(name="qureddy:email.postmaster", value=data.model_dump_json())
            )
        if arc := observed_arc(item):
            _collect_arc_methods(arc, strengths)
        if isinstance(data, DKIMSignature):
            strengths[data.signature_algorithm].add(item.classical_security_level)
            if data.public_key:
                keys.setdefault(data.public_key.spki_sha256, data)
    add_dns_components(bom, result, refs, provides_edges)
    _add_methods(bom, strengths, provides_edges)
    for sig in keys.values():
        _add_key(bom, sig, provides_edges)


def smtp_algorithms(result: ScanResult) -> dict[str, str]:
    """Label the exchange and issuer independently for the document converter."""
    session = verified_smtp_session(result.evidence, smtp_endpoint_id(result))
    if session is None or result.summary.failure_category is not None:
        return {}
    fields = {}
    if session.negotiated_group:
        fields["negotiated_group"] = session.negotiated_group
    issuer = verified_smtp_leaf(session, result.evidence)
    if issuer and issuer.algorithm:
        fields["issuer_algorithm"] = issuer.algorithm
        if issuer.nist_quantum_security_level is not None:
            fields["issuer_level"] = str(issuer.nist_quantum_security_level)
    return fields


def _dns_action(score: DNSScore) -> str | None:
    """Give operators a follow-up for an observed delegation gap or an intentional Null MX."""
    if score.outcome == "null_mx":
        return rule_text(DNS_POLICY, "remediation", outcome=score.outcome)
    if (
        score.outcome == "insecure_mx"
        and score.delegation == "parent_missing"
        and score.remediation
    ):
        check = rule_text(DNS_POLICY, "parent_check", outcome=score.outcome)
        return f"{score.remediation} {check}"
    return score.remediation


def _dns_report(score: DNSScore) -> str:
    """Keep presentation separate from validated score factors and missing units."""
    credit = {}
    for factor in score.factors:
        key = score.credit_state(factor.category.value)
        credit[factor.category.value] = {"state": key, "label": rule_text(DNS_POLICY, key)}
    missing = score.missing_labels()
    counts = Counter(row["label"] for row in credit.values())
    counts.update(missing.values())
    return json.dumps(
        {
            "detail": score.detail,
            "action": _dns_action(score),
            "progress": score.progress,
            "breakdown": " · ".join(f"{n} {label.lower()}" for label, n in counts.items()),
            "credit": credit,
            "missing": missing,
        }
    )


def _add_domain_scores(bom: Bom, result: ScanResult) -> None:
    """Preserve policy explanations and source links even when there are no findings."""
    if isinstance(score := result.summary.quscore, DNSScore):
        factors = score.model_dump_json(include={"factors"})
        bom.metadata.properties.add(Property(name="qureddy:dns.policy_factors", value=factors))
        bom.metadata.properties.add(Property(name="qureddy:dns.report", value=_dns_report(score)))
        if score.delegation:
            bom.metadata.properties.add(
                Property(name="qureddy:dns.delegation", value=score.delegation)
            )
        for control in ("dnssec", "dane"):
            bom.metadata.properties.add(
                Property(name=f"qureddy:dns.{control}_label", value=score.control_label(control))
            )
    if policy := result.summary.policy_score:
        bom.metadata.properties.add(
            Property(name="qureddy:email.policy_score", value=policy.model_dump_json())
        )


def _add_evidence_metadata(bom: Bom, result: ScanResult, prefix: str, item: Evidence) -> None:
    """Keep the score on its delivery and limit DNS exports to redacted observations."""
    fields = {"id": item.id}
    # Single-domain receipts have one unambiguous parent. Batches require a join key.
    if len(result.assets) > 1:
        fields["asset_id"] = item.asset_id
    if item.dns:
        fields["dns"] = item.dns.model_dump_json(exclude_none=True)
    if isinstance(item.email, STSObservation):
        fields["mta_sts"] = item.email.model_dump_json(exclude_none=True)
    if isinstance(item.email, DKIMSignature):
        fields["source"] = item.source
        fields["dkim"] = item.email.model_dump_json(exclude_none=True)
    if isinstance(item.email, DeliveryContext):
        fields.update(_delivery_metadata(result, item.id, item.email))
    for key, value in fields.items():
        bom.metadata.properties.add(Property(name=f"{prefix}.{key}", value=value))


def _delivery_metadata(result: ScanResult, ref: str, data: DeliveryContext) -> dict[str, str]:
    """Keep role, instance and signer on their delivery even when methods are shared."""
    fields = {"context": data.model_dump_json(exclude={"contacts"}, exclude_none=True)}
    if score := result.summary.delivery_scores.get(ref):
        fields["delivery_score"] = score.model_dump_json()
    return fields


def _collect_arc_methods(arc: ARCObservation, strengths: dict[str, set[int | None]]) -> None:
    """Historical AMS declarations identify a method without measuring its key."""
    for signature in arc.signatures:
        if signature.algorithm:
            levels = strengths.setdefault(signature.algorithm, set())
            if signature.requires_key(arc.sets):
                levels.add(signature.classical_security_level)


def _add_methods(
    bom: Bom, strengths: dict[str, set[int | None]], provides_edges: dict[str, list[str]]
) -> None:
    """One component per declared method, even when a message has multiple signers."""
    for name, levels in strengths.items():
        # Mixed key sizes cannot supply one strength for the whole algorithm.
        level = next(iter(levels)) if len(levels) == 1 else None
        add_algorithm_component(
            bom,
            name=name,
            ref=algorithm_ref(name),
            provides_edges=provides_edges,
            algorithm_properties=signature_algorithm_properties(name, level),
            properties=[
                Property(name=f"qureddy:signature.{role.value}", value=algorithm.name)
                for role, algorithm in builtin_catalog().resolve_components(
                    Protocol.DKIM, "dkim.signature", name
                )
            ],
        )


def _add_key(bom: Bom, sig: DKIMSignature, provides_edges: dict[str, list[str]]) -> None:
    """A historical receipt cannot establish current key lifecycle state."""
    key = sig.public_key
    if key is None:
        return
    add_public_key_material(
        bom,
        ref=f"crypto/key/dkim-{key.spki_sha256}",
        name=f"{key.algorithm}-{key.bits} DKIM {key.owner}",
        algorithm_ref=algorithm_ref(sig.signature_algorithm),
        provides_edges=provides_edges,
        size=key.bits,
        state=None,
    )
