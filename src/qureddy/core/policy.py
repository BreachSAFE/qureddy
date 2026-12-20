# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Current hardcoded readiness policy. Structural PQ classification, no YAML loading.

Evidence failure boundary::

    probe attempt ──┬── handshake rejection ──▶ control-rejected finding
                    └── no peer / local failure ─▶ failure evidence only

The policy must not turn transport or local failures into a claim about peer behavior.
"""

from __future__ import annotations

from enum import Enum
from typing import Literal

from pydantic import BaseModel

from qureddy.core import pqc
from qureddy.core.algorithm_profile import classify_key_exchange
from qureddy.core.ids import new_id
from qureddy.core.models import (
    FROZEN,
    LOCAL_CAPABILITY_CATEGORIES,
    Asset,
    Confidence,
    Evidence,
    FailureCategory,
    Finding,
    ObservationType,
    ProbeRole,
    Readiness,
    Severity,
)


class RuleField(str, Enum):
    """Which Evidence attribute a RuleCondition reads."""

    NEGOTIATED_GROUP = "negotiated_group"
    OBSERVATION_TYPE = "observation_type"
    FAILURE_CATEGORY = "failure_category"
    PROBE_ROLE = "probe_role"
    TLS13_NEGOTIATION = "tls13_negotiation"


class RuleCondition(BaseModel):
    """A single condition the evidence must satisfy for a rule to fire."""

    model_config = FROZEN

    field: RuleField
    equals: str | None = None
    failure_category: FailureCategory | None = None
    observation_type: ObservationType | None = None
    failure_category_in: tuple[FailureCategory, ...] | None = None
    probe_role: ProbeRole | None = None
    # #330: structural PQ classification of the negotiated group, replacing the single
    # hardcoded X25519MLKEM768 literal so every standardized/future hybrid is recognized.
    negotiated_group_kind: Literal["hybrid_pq", "pure_pq", "classical_ecdh"] | None = None


class PolicyRule(BaseModel):
    """An MVP policy rule. All conditions must match for the rule to fire."""

    model_config = FROZEN

    id: str
    finding_type: str
    title: str
    description: str
    severity: Severity
    readiness: Readiness
    confidence: Confidence
    conditions: tuple[RuleCondition, ...]
    references: tuple[str, ...] = ()
    remediation: str | None = None
    # CVSS 3.1 fields: only populated when explicitly mapped to a documented vulnerability.
    cvss_score: float | None = None
    cvss_metrics: str | None = None


_LOCAL_NOT_TESTABLE = tuple(LOCAL_CAPABILITY_CATEGORIES)
_PROBE_FAILED = (
    FailureCategory.TARGET_CONNECT_FAILED,
    FailureCategory.TLS_HANDSHAKE_FAILED,
    FailureCategory.SNI_REQUIRED_OR_WRONG,
    FailureCategory.MIDDLEBOX_OR_MTU_FAILURE,
    FailureCategory.PARSE_NO_GROUP,
    FailureCategory.PARSE_AMBIGUOUS,
)
# A control probe can establish peer rejection only after a handshake-level response. DNS,
# transport, SNI, middlebox, and parser failures contain no such fact and must remain neutral
# failure evidence (#759/#896). Keep this narrower than `_PROBE_FAILED`: the latter also drives
# the hybrid probe's unknown-result rule.
_CONTROL_REJECTION_FAILURES = (FailureCategory.TLS_HANDSHAKE_FAILED,)

MVP_POLICY: tuple[PolicyRule, ...] = (
    PolicyRule(
        id="tls.hybrid.negotiated_pq",
        finding_type="tls.kex.hybrid",
        title="TLS 1.3 negotiated a post-quantum hybrid group",
        description=(
            "Server selected a hybrid post-quantum group (an ML-KEM/Kyber KEM with a classical "
            "half, e.g. X25519MLKEM768 or SecP256r1MLKEM768) for TLS 1.3 key exchange."
        ),
        severity=Severity.INFO,
        readiness=Readiness.TRANSITIONAL_HYBRID,
        confidence=Confidence.HIGH,
        conditions=(
            # #330: structural — any standardized/future PQ hybrid, not just X25519MLKEM768.
            RuleCondition(field=RuleField.NEGOTIATED_GROUP, negotiated_group_kind="hybrid_pq"),
            RuleCondition(
                field=RuleField.OBSERVATION_TYPE,
                observation_type=ObservationType.NEGOTIATED,
            ),
        ),
        references=(
            "https://csrc.nist.gov/pubs/fips/203/final",
            "https://datatracker.ietf.org/doc/draft-ietf-tls-ml-kem-key-agreement/",
        ),
    ),
    PolicyRule(
        # #330/#521: an OpenSSL-supported pure post-quantum TLS group (KEM with no
        # classical half) is quantum_safe, not transitional.
        id="tls.pq.negotiated_pure",
        finding_type="tls.kex.pure_pq",
        title="TLS 1.3 negotiated a pure post-quantum group",
        description=(
            "Server selected a pure post-quantum group (a KEM with no classical half) for "
            "TLS 1.3 key exchange; this provides post-quantum confidentiality on its own."
        ),
        severity=Severity.INFO,
        readiness=Readiness.QUANTUM_SAFE,
        confidence=Confidence.HIGH,
        conditions=(
            RuleCondition(field=RuleField.NEGOTIATED_GROUP, negotiated_group_kind="pure_pq"),
            RuleCondition(
                field=RuleField.OBSERVATION_TYPE,
                observation_type=ObservationType.NEGOTIATED,
            ),
        ),
        references=("https://csrc.nist.gov/pubs/fips/203/final",),
    ),
    PolicyRule(
        id="tls.hybrid.not_testable",
        finding_type="tls.kex.not_testable",
        title="Local OpenSSL cannot test X25519MLKEM768",
        description=(
            "Local OpenSSL is missing, is outside the supported 3.5.x LTS series, or lacks "
            "the X25519MLKEM768 group; the scanner cannot determine the target's "
            "hybrid posture."
        ),
        severity=Severity.INFO,
        readiness=Readiness.UNKNOWN,
        confidence=Confidence.HIGH,
        conditions=(
            RuleCondition(
                field=RuleField.FAILURE_CATEGORY,
                failure_category_in=_LOCAL_NOT_TESTABLE,
            ),
        ),
    ),
    PolicyRule(
        id="tls.hybrid.probe_failed",
        finding_type="tls.kex.probe_failed",
        title="TLS probe failed",
        description=("The TLS probe did not produce parseable evidence of the negotiated group."),
        severity=Severity.INFO,
        readiness=Readiness.UNKNOWN,
        confidence=Confidence.MEDIUM,
        conditions=(
            # Issue #232: scoped to the hybrid-readiness probe specifically.
            # Without this, a classical control probe's failure (which is
            # not evidence the hybrid probe failed — a hybrid-only server
            # is *expected* to reject pure classical) fired this exact
            # rule, turning a correct transitional_hybrid scan into a
            # reported "probe failed" / exit 2. Live-verified with the pinned
            # OpenSSL 3.5.7 LTS client: a hybrid-only server (accepts
            # X25519MLKEM768, rejects X25519) negotiated hybrid cleanly while its classical
            # control failed with TLS_HANDSHAKE_FAILED — that failure must
            # not attribute to the hybrid probe.
            RuleCondition(field=RuleField.PROBE_ROLE, probe_role=ProbeRole.HYBRID_READINESS),
            RuleCondition(
                field=RuleField.FAILURE_CATEGORY,
                failure_category_in=_PROBE_FAILED,
            ),
        ),
    ),
    PolicyRule(
        id="tls.hybrid.downgraded_to_classical",
        finding_type="tls.kex.unexpected_group",
        title="Server rejected requested TLS 1.3 group and negotiated a different one",
        description=(
            "The probe requested a specific TLS 1.3 group but the server "
            "negotiated a different group instead, indicating the requested "
            "group (often the PQC hybrid candidate) is unsupported."
        ),
        severity=Severity.LOW,
        readiness=Readiness.QUANTUM_VULNERABLE,
        confidence=Confidence.MEDIUM,
        conditions=(
            # Issue #232 follow-through on #235's own documented caveat:
            # scoped to the hybrid probe so a classical-control probe that
            # (rarely, but possibly) reports UNEXPECTED_GROUP is not read
            # as "the PQC candidate is unsupported" — that claim only
            # makes sense for the probe that was actually requesting it.
            RuleCondition(field=RuleField.PROBE_ROLE, probe_role=ProbeRole.HYBRID_READINESS),
            RuleCondition(
                field=RuleField.FAILURE_CATEGORY,
                failure_category=FailureCategory.UNEXPECTED_GROUP,
            ),
        ),
    ),
    PolicyRule(
        id="tls.classical.negotiated_x25519",
        finding_type="tls.kex.classical",
        title="Classical X25519 available on TLS 1.3",
        description=(
            "The TLS 1.3 probe negotiated X25519. This "
            "demonstrates the server still accepts pure classical key "
            "exchange when offered, which provides no protection against "
            "harvest-now-decrypt-later. A separate hybrid finding may "
            "also be present if the server prefers X25519MLKEM768 when "
            "both groups are offered."
        ),
        severity=Severity.LOW,
        readiness=Readiness.QUANTUM_VULNERABLE,
        confidence=Confidence.HIGH,
        conditions=(
            RuleCondition(field=RuleField.NEGOTIATED_GROUP, equals="X25519"),
            RuleCondition(
                field=RuleField.OBSERVATION_TYPE,
                observation_type=ObservationType.NEGOTIATED,
            ),
        ),
        references=(
            "https://csrc.nist.gov/pubs/sp/800/131/a/r3/final",
            "https://www.cisa.gov/quantum-readiness",
        ),
        remediation=(
            "Enable post-quantum hybrid key exchange (X25519MLKEM768) alongside classical groups. "
            "Configure server to prefer hybrid groups when client supports them."
        ),
    ),
    PolicyRule(
        id="tls.classical.negotiated_ecdh",
        finding_type="tls.kex.classical",
        title="TLS 1.3 negotiated a classical ECDH group",
        description="The observed handshake used classical elliptic-curve key exchange.",
        severity=Severity.LOW,
        readiness=Readiness.QUANTUM_VULNERABLE,
        confidence=Confidence.HIGH,
        conditions=(
            RuleCondition(field=RuleField.NEGOTIATED_GROUP, negotiated_group_kind="classical_ecdh"),
            RuleCondition(field=RuleField.TLS13_NEGOTIATION),
        ),
    ),
    PolicyRule(
        id="tls.classical.control_rejected",
        finding_type="tls.kex.classical_control_rejected",
        title="Classical control probe rejected — no pure-classical fallback accepted",
        description=(
            "The forced classical-only control probe did not negotiate. When "
            "the hybrid probe succeeded, this is a positive hardening signal: "
            "the server offers no pure-classical downgrade path. Readiness is "
            "deliberately NOT_APPLICABLE — it never overrides the hybrid or "
            "legacy-protocol axes, which are the actual readiness signal; this "
            "finding only records that the control probe itself was rejected "
            "(issue #232 — this was previously misattributed to "
            "tls.hybrid.probe_failed, incorrectly turning a successful hybrid "
            "scan into a reported failure)."
        ),
        severity=Severity.INFO,
        readiness=Readiness.NOT_APPLICABLE,
        confidence=Confidence.HIGH,
        conditions=(
            RuleCondition(field=RuleField.PROBE_ROLE, probe_role=ProbeRole.CLASSICAL_CONTROL),
            RuleCondition(
                field=RuleField.FAILURE_CATEGORY,
                failure_category_in=_CONTROL_REJECTION_FAILURES,
            ),
        ),
    ),
)


def is_tls13_negotiation(item: Evidence) -> bool:
    """Recognize successful TLS 1.3 handshakes from both group and suite probes."""
    return (
        item.protocol == "tls"
        and item.protocol_version == "TLSv1.3"
        and item.observation_type is ObservationType.NEGOTIATED
        and item.failure_category is None
    )


def classify_evidence(asset: Asset, evidence: list[Evidence]) -> list[Finding]:
    """Classify a list of Evidence into Finding objects.

    A rule fires once per matching Evidence. Each finding lists the
    matching evidence_ids; min_length=1 is enforced by the model.
    """
    findings: list[Finding] = []
    for ev in evidence:
        for rule in MVP_POLICY:
            if _rule_matches(rule, ev):
                findings.append(_build_finding(asset, rule, ev))
                break
    return findings


def _rule_matches(rule: PolicyRule, evidence: Evidence) -> bool:
    return all(_condition_matches(c, evidence) for c in rule.conditions)


def _negotiated_group_matches(condition: RuleCondition, group: str | None) -> bool:
    """Match the negotiated group: structural PQ kind (#330) or exact ``equals``."""
    if condition.negotiated_group_kind == "hybrid_pq":
        return group is not None and pqc.is_hybrid_pq(group)
    if condition.negotiated_group_kind == "pure_pq":
        return group is not None and pqc.is_pure_pq(group)
    if condition.negotiated_group_kind == "classical_ecdh":
        profile = classify_key_exchange(group) if group else None
        return profile is not None and profile.curve is not None
    return group == condition.equals


def _condition_matches(condition: RuleCondition, evidence: Evidence) -> bool:
    if condition.field is RuleField.NEGOTIATED_GROUP:
        return _negotiated_group_matches(condition, evidence.negotiated_group)
    if condition.field is RuleField.OBSERVATION_TYPE:
        return evidence.observation_type is condition.observation_type
    if condition.field is RuleField.FAILURE_CATEGORY:
        if condition.failure_category is not None:
            return evidence.failure_category is condition.failure_category
        if condition.failure_category_in is not None:
            return evidence.failure_category in condition.failure_category_in
    if condition.field is RuleField.PROBE_ROLE:
        return evidence.probe_role is condition.probe_role
    return condition.field is RuleField.TLS13_NEGOTIATION and is_tls13_negotiation(evidence)


def _build_finding(asset: Asset, rule: PolicyRule, evidence: Evidence) -> Finding:
    profile = (
        classify_key_exchange(evidence.negotiated_group)
        if evidence.negotiated_group is not None
        else None
    )
    return Finding(
        id=new_id("finding"),
        asset_id=asset.id,
        evidence_ids=(evidence.id,),
        rule_id=rule.id,
        finding_type=rule.finding_type,
        title=rule.title,
        description=rule.description,
        severity=rule.severity,
        readiness=rule.readiness,
        confidence=rule.confidence,
        # Runtime is evidence provenance. Carry it onto the canonical finding
        # so JSON, CBOM annotations, and Rich do not disagree about origin.
        runtime=evidence.runtime,
        algorithm=evidence.algorithm or evidence.negotiated_group,
        protocol_version=evidence.protocol_version,
        negotiated_group=evidence.negotiated_group,
        primitive=profile.primitive if profile is not None else None,
        parameter_set_identifier=(
            profile.parameter_set_identifier if profile is not None else None
        ),
        nist_quantum_security_level=(
            profile.nist_quantum_security_level if profile is not None else None
        ),
        references=rule.references,
        remediation=rule.remediation,
        cvss_score=rule.cvss_score,
        cvss_metrics=rule.cvss_metrics,
    )
