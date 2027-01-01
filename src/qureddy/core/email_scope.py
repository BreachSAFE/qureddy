# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Canonical evidence → bound signatures and negotiations → scoring and posture.

A message digest alone cannot transfer an examination between assets. The TLS
projection and the saved SMTP receipt must also describe the same exchange.
"""

from __future__ import annotations

from collections import defaultdict
from typing import TYPE_CHECKING, Literal

from qureddy.core.email import DNS_DKIM_SOURCE, DKIMSignature
from qureddy.core.email_policy import DeliveryContext
from qureddy.core.email_provider_score import has_receiver_result
from qureddy.core.quscore import QUSCORE_MAX
from qureddy.core.vocabulary import FailureCategory, ObservationType

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping, Sequence

    from qureddy.core.certificate import CertificateDetails
    from qureddy.core.email import DKIMAssessment
    from qureddy.core.email_arc import ARCObservation
    from qureddy.core.email_score import EmailScope, EmailScore
    from qureddy.core.models import Asset, Evidence, Finding, ScanResult

INBOX_MESSAGE_SOURCE = "Collected inbox message"
LIVE_SMTP_SOURCE = "Live SMTP connection"


def observed_arc(row: Evidence) -> ARCObservation | None:
    """A delivery can carry both SMTP facts and independently declared ARC methods."""
    if row.failure_category is None and isinstance(row.email, DeliveryContext):
        return row.email.arc
    return None


def dkim_by_evidence(
    findings: Sequence[Finding], evidence: Sequence[Evidence]
) -> dict[str, DKIMAssessment]:
    """Bind assessments to signatures only. Supporting DNS responses are not signatures."""
    signatures = {row.id: row.asset_id for row in evidence if isinstance(row.email, DKIMSignature)}
    return {
        ref: finding.dkim
        for finding in findings
        if finding.dkim is not None
        for ref in finding.evidence_ids
        if signatures.get(ref) == finding.asset_id
    }


def signature_source(sig: DKIMSignature, source: str) -> str:
    """An unchecked signature is only a declaration, even in a DNS-backed batch."""
    return "DKIM signature header" if sig.verdict == "unchecked" else source


def linked_email_evidence(result: ScanResult, finding: Finding) -> dict[str, Evidence]:
    """Only a child delivery can share exact DKIM or ARC questions from its domain."""
    refs = set(finding.evidence_ids)
    linked = {row.id: row for row in result.evidence if row.id in refs}
    if len(linked) != len(finding.evidence_ids):
        return {}
    if all(row.asset_id == finding.asset_id for row in linked.values()):
        return linked
    return linked if _has_shared_keys(result, finding, linked) else {}


def is_delivery_child(finding: Finding, assets: tuple[Asset, ...]) -> bool:
    """Child assets own their delivery even when the report target is a shared domain."""
    return any(
        asset.id == finding.asset_id and asset.asset_type == "email.delivery" for asset in assets
    )


def _has_shared_keys(result: ScanResult, finding: Finding, linked: dict[str, Evidence]) -> bool:
    """Shared key lookups support the delivery while its primary observation stays local."""
    if not is_delivery_child(finding, result.assets):
        return False
    match finding.evidence_ids:
        case (primary, key) if finding.rule_id == "email.dkim.signature":
            return _shared_dkim_key(result, finding, linked[primary], linked[key])
        case (primary, *keys) if keys and finding.rule_id == "email.arc":
            questions = tuple(linked[key] for key in keys)
            return _shared_arc_keys(result, finding, linked[primary], questions)
    return False


def _shared_dkim_key(
    result: ScanResult, finding: Finding, signature: Evidence, question: Evidence
) -> bool:
    """The root owns the DNS lookup. Its TXT record never owns a message grade."""
    sig = signature.email
    assessment = finding.dkim
    if not isinstance(sig, DKIMSignature) or not assessment:
        return False
    identity = (sig.domain.lower(), sig.selector.lower(), sig.verdict)
    if identity != (assessment.domain, assessment.selector, assessment.verdict):
        return False
    expected = (finding.asset_id, finding.rule_id, signature_source(sig, DNS_DKIM_SOURCE))
    if (signature.asset_id, signature.evidence_type, signature.source) != expected:
        return False
    return _root_key_owner(result, question) == sig.key_owner


def _shared_arc_keys(
    result: ScanResult, finding: Finding, delivery: Evidence, questions: tuple[Evidence, ...]
) -> bool:
    """A shared selector must belong to this chain's verification set."""
    context = delivery.email
    if not isinstance(context, DeliveryContext) or not (arc := context.arc):
        return False
    if not _is_inbox_context(delivery, finding.asset_id):
        return False
    if (finding.protocol, finding.finding_type) != ("email", f"email.arc.{arc.verification}"):
        return False
    # A lookup budget can leave an unchecked chain with only some of its questions.
    owners = {_root_key_owner(result, question) for question in questions}
    if len(owners) != len(questions) or not owners.issubset(arc.owners):
        return False
    return arc.verification == "unchecked" or len(owners) == len(arc.owners)


def _is_inbox_context(row: Evidence, asset_id: str) -> bool:
    """An inbox context can also carry the delivery's negotiated SMTP session."""
    if row.dns or (row.asset_id, row.source) != (asset_id, INBOX_MESSAGE_SOURCE):
        return False
    kind = (row.protocol, row.evidence_type)
    return kind == ("email", "email.delivery") or has_bound_negotiation(row)


def _root_key_owner(result: ScanResult, question: Evidence) -> str | None:
    """Only a TXT question on this report's domain can support a child signature."""
    if not question.dns or (question.protocol, question.evidence_type) != ("dns", "dns.txt"):
        return None
    if question.dns.rrtype != "TXT":
        return None
    root = (question.asset_id, "email.domain", result.target.locator)
    if any((asset.id, asset.asset_type, asset.locator) == root for asset in result.assets):
        return question.dns.name
    return None


def has_null_mx(findings: Sequence[Finding]) -> bool:
    """Only the recipient's explicit Null MX excludes inbound transport (RFC 7505 §3)."""
    return any(item.finding_type == "email.dane.not_applicable" for item in findings)


def _message_key(item: Evidence) -> tuple[str, str, str] | None:
    """Bind examined signatures to their asset, message and exact author domain."""
    data = item.email
    if isinstance(data, DKIMSignature) and item.evidence_type == "email.dkim.signature":
        return item.asset_id, data.message_sha256, data.from_domain.lower()
    if (
        isinstance(data, DeliveryContext)
        and data.dkim_examination == "signed"
        and data.message_sha256
        and data.author_domain
    ):
        return item.asset_id, data.message_sha256, data.author_domain.lower()
    return None


def _signature_index(evidence: Sequence[Evidence]) -> dict[tuple[str, str, str], list[Evidence]]:
    signatures: dict[tuple[str, str, str], list[Evidence]] = defaultdict(list)
    for item in evidence:
        if isinstance(item.email, DKIMSignature) and (key := _message_key(item)):
            signatures[key].append(item)
    return signatures


def delivery_groups(
    evidence: Sequence[Evidence],
) -> Iterator[tuple[Evidence, DeliveryContext, tuple[Evidence, ...]]]:
    """Retain every delivery, including messages without a bound signature."""
    signatures = _signature_index(evidence)
    assets: set[str] = set()
    for row in evidence:
        if isinstance(row.email, DeliveryContext):
            # A finding names one delivery by its asset. Two contexts would make order matter.
            if row.asset_id in assets:
                raise ValueError("duplicate delivery asset")
            assets.add(row.asset_id)
            key = _message_key(row)
            yield row, row.email, tuple(signatures.get(key, ())) if key else ()


def delivery_scope(
    context: DeliveryContext, *, complete_tls: bool, signing_factors: bool
) -> EmailScope:
    """A complete SMTP measurement and a message together establish delivery scope."""
    if complete_tls:
        return "delivery" if context.message_sha256 else "transport"
    if context.message_sha256:
        if signing_factors:
            return "message"
        if has_receiver_result(context):
            return "provider"
        if not context.transport or context.dkim_examination == "signed":
            return "message"
    return "transport" if context.transport else "policy"


def ungraded_scope(
    evidence: Sequence[Evidence],
) -> tuple[
    EmailScope, Literal["fail", "unreported"], Literal["starttls_unavailable", "unreported"]
]:
    """Keep the peer check and observed SMTP outcome independent of a delivery grade."""
    for row in evidence:
        if row.evidence_type == "email.smtp.connection":
            if row.failure_category is FailureCategory.SMTP_STARTTLS_NOT_ADVERTISED:
                return "transport", "unreported", "starttls_unavailable"
            failed = row.failure_category is FailureCategory.TLS_CERTIFICATE_VERIFICATION_FAILED
            return "transport", "fail" if failed else "unreported", "unreported"
    return "policy", "unreported", "unreported"


def primary_delivery(scores: Mapping[str, EmailScore]) -> tuple[str, EmailScore] | None:
    """Keep the source evidence ID alongside the delivery selected for the run."""
    return min(scores.items(), key=delivery_priority, default=None)


def delivery_priority(
    entry: tuple[str, EmailScore],
) -> tuple[bool, int, bool, bool, bool, int, str]:
    """Prefer measured deliveries, then receiver decisions, then policy observations."""
    ref, grade = entry
    # Keep ungraded adverse observations visible. Never compare provider and hop points.
    score = grade.score
    return (
        grade.status == "insufficient",
        {"provider": 1, "policy": 2}.get(grade.scope, 0),
        grade.status != "adverse",
        score is None,
        grade.scope == "message",
        score if score is not None else QUSCORE_MAX,
        ref,
    )


def signing_state(context: DeliveryContext, claims: list[DKIMSignature]) -> tuple[str, ...]:
    """Keep an unexamined message distinct from an unreported delivery."""
    if claims:
        return tuple(sorted({sig.verdict for sig in claims}))
    if context.message_sha256:
        return (context.dkim_examination,)
    return ("unreported",)


def signature_body_scope(sig: DKIMSignature, assessment: DKIMAssessment | None) -> str:
    """Qualify the declared body length using only this signature's linked assessment."""
    limit = sig.body_length_limit
    if assessment and assessment.eligible_for(sig):
        return _verified_body_scope(limit)
    declared = "no l= limit" if limit is None else f"l={limit}"
    return f"Body coverage unverified ({declared})."


def _verified_body_scope(limit: int | None) -> str:
    """An omitted length covers the canonicalized body, while zero covers no bytes."""
    if limit is None:
        return "Full canonicalized body covered (no l= limit)."
    if limit == 0:
        return "No body bytes covered (l=0)."
    return f"Body coverage limited to {limit} canonicalized bytes (l={limit})."


def has_bound_negotiation(row: Evidence) -> bool:
    """Conflicting, offered or incomplete parameters cannot establish SMTP protection."""
    if not isinstance(row.email, DeliveryContext) or not (session := row.email.transport):
        return False
    projection = row.protocol_version, row.cipher_suite, row.negotiated_group
    return all(
        (
            session.has_negotiation,
            row.evidence_type == "tls.negotiation",
            row.protocol == "tls",
            row.observation_type is ObservationType.NEGOTIATED,
            row.failure_category is None,
            projection == (session.tls, session.cipher, session.group),
        )
    )


def has_verified_smtp_negotiation(row: Evidence) -> bool:
    """The live socket verifies the peer independently of leaf inventory."""
    if row.source != LIVE_SMTP_SOURCE or not isinstance(row.email, DeliveryContext):
        return False
    session = row.email.transport
    return (
        session is not None
        and session.certificate_validation == "pass"
        and has_bound_negotiation(row)
    )


def verified_smtp_session(evidence: Sequence[Evidence], asset_id: str | None) -> Evidence | None:
    """Reject ambiguous sessions before filtering by verification or category."""
    if asset_id is None:
        return None
    sessions = [row for row in evidence if isinstance(row.email, DeliveryContext)]
    if len(sessions) != 1:
        return None
    row = sessions[0]
    return row if row.asset_id == asset_id and has_verified_smtp_negotiation(row) else None


def _observed_smtp_signature(item: Evidence, asset_id: str) -> bool:
    """Allow only certificate observations from the live connection on this asset."""
    return (
        (item.asset_id, item.source) == (asset_id, LIVE_SMTP_SOURCE)
        and (item.protocol, item.evidence_type) == ("tls", "tls.cert.signature")
        and item.observation_type is ObservationType.OBSERVED
        and item.failure_category is None
    )


def verified_smtp_leaf(row: Evidence, evidence: Sequence[Evidence]) -> Evidence | None:
    """Bind scoring and interpretation to the same verified SMTP leaf."""
    if not has_verified_smtp_negotiation(row):
        return None
    leaves = [item for item in evidence if _observed_smtp_signature(item, row.asset_id)]
    return _issuer_leaf(leaves[0]) if len(leaves) == 1 else None


def _is_peer_leaf(certificate: CertificateDetails) -> bool:
    # The verified peer socket supplies the leaf even when Basic Constraints
    # are absent. Never attribute a CA or later chain member to that position.
    if certificate.is_ca or certificate.certificate_role not in {None, "leaf"}:
        return False
    return certificate.chain is None or not certificate.chain.wire_index


def _issuer_leaf(leaf: Evidence) -> Evidence | None:
    """Use the issuer signature only when the certificate corroborates the row."""
    algorithm = leaf.algorithm
    if not algorithm or algorithm.strip().upper() in {"", "UNKNOWN"}:
        return None
    certificate = leaf.certificate
    if not certificate or certificate.signature_algorithm != algorithm:
        return None
    return leaf if _is_peer_leaf(certificate) else None


def smtp_endpoint_id(result: ScanResult) -> str | None:
    """Only a single SMTP asset at the requested endpoint can own the connection."""
    if result.target.scheme != "email" or result.target.port is None:
        return None
    target = ("email.smtp", "email", result.target.locator)
    endpoints = [
        asset.id
        for asset in result.assets
        if (asset.asset_type, asset.protocol, asset.locator) == target
    ]
    return endpoints[0] if len(endpoints) == 1 else None


def interpretation_refs(result: ScanResult) -> tuple[str, ...]:
    """Cite a verified SMTP issuer once alongside its endpoint's negotiation."""
    endpoint = smtp_endpoint_id(result)
    refs: list[str] = []
    for item in result.evidence:
        if (
            item.email is not None
            or item.dns is not None
            or item.evidence_type == "email.smtp.connection"
        ):
            refs.append(item.id)
        if item.asset_id == endpoint and (leaf := verified_smtp_leaf(item, result.evidence)):
            refs.append(leaf.id)
    return tuple(dict.fromkeys(refs))


def scoped_observations(evidence: Sequence[Evidence]) -> tuple[Evidence, ...]:
    """Keep unrelated signatures out of posture, preserving the original forensic record."""
    groups = tuple(delivery_groups(evidence))
    linked = {row.id for _, _, signatures in groups for row in signatures}
    rows = tuple(
        row for row in evidence if not isinstance(row.email, DKIMSignature) or row.id in linked
    )
    if len(groups) <= 1:
        return rows
    # Multiple imports have no natural file order. Keep one asset's facts together.
    return tuple(sorted(rows, key=lambda row: (row.asset_id, row.id)))
