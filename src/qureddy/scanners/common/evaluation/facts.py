# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Protocol evidence and findings -> normalized facts -> shared posture evaluation."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from pydantic import BaseModel, ConfigDict

from qureddy.core.models import (
    AxisStatus,
    Evidence,
    Finding,
    HndlExposure,
    HygieneStatus,
    ObservationType,
    PqcSupport,
    ProbeRole,
    Readiness,
)
from qureddy.core.policy import is_tls13_negotiation
from qureddy.core.quscore import tls_fallback
from qureddy.core.signals import SemanticSignal
from qureddy.core.vocabulary import WALLET_SIGNATURE_EVIDENCE

#: Finding the wallet scanner records for what kind of account it read, and the
#: value that means the address holds no externally owned key.
_WALLET_ACCOUNT_KIND = "account.kind"
_WALLET_CONTRACT = "contract"


class PostureFacts(BaseModel):
    """Protocol adapter output; the evaluator never parses raw evidence."""

    model_config = ConfigDict(frozen=True)

    protocol: str
    support: PqcSupport
    hndl_exposure: HndlExposure
    hygiene_status: HygieneStatus
    protocol_hygiene: AxisStatus | None = None
    fallback_status: AxisStatus | None = None
    negotiated_algorithm: str | None = None
    ike_sessions: int = 0
    ike_installed: int = 0
    tls13_negotiated: bool = False
    classical_alternative: str | None = None
    certificate_chain_signature: str | None = None
    weak_algorithms: tuple[str, ...] = ()
    #: The examined account holds no key of its own. See PostureSignals.
    account_without_key: bool = False


@dataclass(frozen=True, slots=True)
class PostureSignals:
    """Neutral policy signals derived once from protocol-specific records."""

    hybrid: bool
    pure_pq: bool
    classical_kex: bool
    hybrid_failed: bool
    downgrade_action_needed: bool
    authentication_classical: bool
    authentication_pq: bool
    classical_certificate: bool
    legacy_protocol: bool
    weak_algorithm: bool
    protocol_action_needed: bool
    hygiene_weak: bool
    #: The examined account holds no key of its own, so there is nothing at this
    #: address to harvest and nothing here to call unmeasured. A contract account
    #: is the case: its owner and upgrade keys sit elsewhere (#991).
    account_without_key: bool
    semantic: frozenset[SemanticSignal]
    fallback_status: AxisStatus | None = None
    classical_alternative: str | None = None


def derive_signals(
    findings: list[Finding], evidence: list[Evidence], *, protocol: str = ""
) -> PostureSignals:
    """Translate protocol finding IDs into stable evaluator signals."""
    types = {finding.finding_type for finding in findings}
    rules = {finding.rule_id for finding in findings}
    evidence_types = {item.evidence_type for item in evidence}
    semantic = _semantic_signals(findings, types, rules, evidence_types)
    hybrid = SemanticSignal.HYBRID_PQC in semantic
    pure_pq = SemanticSignal.PURE_PQC in semantic
    fallback = alternative = None
    if protocol == "tls" and (hybrid or pure_pq):
        fallback, detail, _ = tls_fallback(evidence, findings)
        if fallback is AxisStatus.ACTION_NEEDED:
            alternative = detail
    classical_kex = SemanticSignal.CLASSICAL_KEX in semantic
    hybrid_failed = SemanticSignal.HYBRID_PROBE_FAILED in semantic
    legacy_protocol = SemanticSignal.LEGACY_PROTOCOL in semantic
    weak_algorithm = SemanticSignal.WEAK_ALGORITHM in semantic
    return PostureSignals(
        hybrid=hybrid,
        pure_pq=pure_pq,
        fallback_status=fallback,
        classical_alternative=alternative,
        classical_kex=classical_kex,
        hybrid_failed=hybrid_failed,
        downgrade_action_needed=SemanticSignal.DOWNGRADE_ACTION_NEEDED in semantic,
        authentication_classical=SemanticSignal.AUTHENTICATION_CLASSICAL in semantic,
        authentication_pq=SemanticSignal.AUTHENTICATION_PQ in semantic,
        classical_certificate=SemanticSignal.CLASSICAL_CERTIFICATE in semantic,
        legacy_protocol=legacy_protocol,
        weak_algorithm=weak_algorithm,
        protocol_action_needed=SemanticSignal.PROTOCOL_ACTION_NEEDED in semantic,
        hygiene_weak=weak_algorithm,
        account_without_key=_account_without_key(findings, evidence_types),
        semantic=frozenset(semantic),
    )


def tls13_not_offered(evidence: list[Evidence]) -> bool:
    """A successful suite probe can negotiate a group outside the forced group set."""
    if any(is_tls13_negotiation(item) for item in evidence):
        return False
    probes = [
        item
        for item in evidence
        if item.probe_role
        in {
            ProbeRole.HYBRID_READINESS,
            ProbeRole.HYBRID_COVERAGE,
            ProbeRole.PURE_PQ_COVERAGE,
            ProbeRole.CLASSICAL_CONTROL,
        }
    ]
    return bool(probes) and all(
        item.observation_type is ObservationType.NOT_OFFERED for item in probes
    )


def _semantic_signals(
    findings: list[Finding],
    types: set[str],
    rules: set[str],
    evidence_types: set[str],
) -> set[SemanticSignal]:
    """Map legacy protocol identifiers to the stable signal taxonomy once."""
    signals = {
        signal
        for signal, predicate in _SIGNAL_PREDICATES
        if predicate(findings, types, rules, evidence_types)
    }
    if SemanticSignal.WEAK_ALGORITHM in signals:
        signals.update({SemanticSignal.DOWNGRADE_ACTION_NEEDED, SemanticSignal.HYGIENE_WEAK})
    return signals


SignalPredicate = Callable[[list[Finding], set[str], set[str], set[str]], bool]


def _hybrid_signal(findings: list[Finding], *_: set[str]) -> bool:
    """Return whether a transitional hybrid finding was observed."""
    return _finding_pair_signal(
        findings,
        finding_type_suffix="kex.hybrid",
        readiness=Readiness.TRANSITIONAL_HYBRID,
    )


def _pure_pq_signal(findings: list[Finding], *_: set[str]) -> bool:
    """Return whether a pure post-quantum finding was observed."""
    return _finding_pair_signal(
        findings,
        finding_type_suffix="kex.pure_pq",
        readiness=Readiness.QUANTUM_SAFE,
    )


def _classical_kex_signal(findings: list[Finding], *_: set[str]) -> bool:
    """Return whether a classical key-exchange path was observed."""
    return any(
        finding.readiness is Readiness.QUANTUM_VULNERABLE
        and any(_has_suffix({finding.finding_type}, suffix) for suffix in ("kex.classical",))
        for finding in findings
    )


def _finding_pair_signal(
    findings: list[Finding],
    *,
    finding_type_suffix: str,
    readiness: Readiness,
) -> bool:
    """Require the canonical finding-type and readiness pair for a KEX signal."""
    return any(
        finding.readiness is readiness and _has_suffix({finding.finding_type}, finding_type_suffix)
        for finding in findings
    )


def _rule_signal(suffix: str) -> SignalPredicate:
    """Build a predicate for a rule suffix."""
    return lambda _findings, _types, rules, _evidence: _has_suffix(rules, suffix)


def _type_signal(suffix: str) -> SignalPredicate:
    """Build a predicate for a finding-type suffix."""
    return lambda _findings, types, _rules, _evidence: _has_suffix(types, suffix)


def _weak_signal(_: list[Finding], types: set[str], _rules: set[str], __: set[str]) -> bool:
    """Return whether an explicit weak algorithm finding was observed."""
    return any(
        _has_suffix(types, suffix) for suffix in ("kex.weak", "hostkey.weak", "transport.weak")
    )


def _legacy_protocol_signal(
    _: list[Finding], types: set[str], rules: set[str], __: set[str]
) -> bool:
    """Preserve legacy-protocol posture when a finding also carries a weak-algorithm type."""
    return any(_has_suffix(values, "legacy.protocol_offered") for values in (types, rules))


def _authentication_classical_signal(
    findings: list[Finding], types: set[str], _rules: set[str], evidence_types: set[str]
) -> bool:
    """Return whether classical authentication evidence was observed."""
    return any(
        (
            _has_suffix(types, "cert.classical_signature"),
            _has_suffix(evidence_types, "hostkey"),
            _has_suffix(types, "hostkey.weak"),
            _wallet_account_signs(findings, evidence_types),
        )
    )


def _account_without_key(findings: list[Finding], evidence_types: set[str]) -> bool:
    """Whether a wallet scan read an account that holds no key of its own."""
    return WALLET_SIGNATURE_EVIDENCE in evidence_types and any(
        finding.finding_type == _WALLET_ACCOUNT_KIND
        and finding.title.endswith(f": {_WALLET_CONTRACT}")
        for finding in findings
    )


def _wallet_account_signs(findings: list[Finding], evidence_types: set[str]) -> bool:
    """Whether the account this scan examined authenticates with a key of its own.

    The signing evidence records a chain-level fact: every account on these
    chains signs on secp256k1. A contract account holds no externally owned key,
    so that fact says nothing about this address, and its owner and upgrade keys
    sit elsewhere and were never examined. Reading the evidence alone made a
    contract read `at_risk` with no key present to harvest (#991).

    Pairs the evidence with the scanner's own reading of the account, the way
    `_finding_pair_signal` pairs a finding type with a readiness.
    """
    return WALLET_SIGNATURE_EVIDENCE in evidence_types and not _account_without_key(
        findings, evidence_types
    )


_SIGNAL_PREDICATES: tuple[tuple[SemanticSignal, SignalPredicate], ...] = (
    (SemanticSignal.HYBRID_PQC, _hybrid_signal),
    (SemanticSignal.PURE_PQC, _pure_pq_signal),
    (SemanticSignal.CLASSICAL_KEX, _classical_kex_signal),
    (SemanticSignal.HYBRID_PROBE_FAILED, _rule_signal("hybrid.probe_failed")),
    (SemanticSignal.LEGACY_PROTOCOL, _legacy_protocol_signal),
    (SemanticSignal.DOWNGRADE_ACTION_NEEDED, _rule_signal("classical.protocol_offered")),
    (SemanticSignal.WEAK_ALGORITHM, _weak_signal),
    (
        SemanticSignal.PROTOCOL_ACTION_NEEDED,
        lambda _f, types, _r, _e: any(
            (_has_suffix(types, "transport.weak"), _has_suffix(types, "terrapin.posture"))
        ),
    ),
    (SemanticSignal.AUTHENTICATION_CLASSICAL, _authentication_classical_signal),
    (SemanticSignal.AUTHENTICATION_PQ, _type_signal("cert.pq_signature")),
    (SemanticSignal.CLASSICAL_CERTIFICATE, _type_signal("cert.classical_signature")),
)


def _has_suffix(values: set[str], suffix: str) -> bool:
    """Match a semantic finding suffix without coupling to a protocol prefix."""
    return any(value == suffix or value.endswith(f".{suffix}") for value in values)


def normalize_facts(
    findings: list[Finding],
    evidence: list[Evidence],
    *,
    protocol: str,
    support: PqcSupport,
    hndl_exposure: HndlExposure,
    hygiene_status: HygieneStatus,
    signals: PostureSignals | None = None,
    protocol_hygiene: AxisStatus | None = None,
) -> PostureFacts:
    """Normalize adapter observations before handing them to the evaluator."""
    signals = signals or derive_signals(findings, evidence, protocol=protocol)
    return PostureFacts(
        protocol=protocol,
        support=support,
        hndl_exposure=hndl_exposure,
        hygiene_status=hygiene_status,
        negotiated_algorithm=negotiated_group(evidence),
        ike_installed=sum(row.ike_installed is not None for row in evidence)
        if protocol == "ike"
        else 0,
        ike_sessions=sum(row.ike_session is not None for row in evidence)
        if protocol == "ike"
        else 0,
        tls13_negotiated=protocol == "tls" and any(is_tls13_negotiation(e) for e in evidence),
        classical_alternative=signals.classical_alternative,
        fallback_status=signals.fallback_status,
        protocol_hygiene=protocol_hygiene,
        certificate_chain_signature=_certificate_signature(findings),
        weak_algorithms=_weak_algorithms(findings, evidence),
        account_without_key=signals.account_without_key,
    )


def negotiated_group(evidence: list[Evidence]) -> str | None:
    """Use only explicit group selections. A finding may also cite unrelated observations."""
    return next(
        (
            record.negotiated_group
            for record in evidence
            if record.observation_type is ObservationType.NEGOTIATED
            and record.failure_category is None
            and record.negotiated_group
        ),
        None,
    )


def _certificate_signature(findings: list[Finding]) -> str | None:
    return next(
        (
            finding.algorithm
            for finding in findings
            if _has_suffix({finding.finding_type}, "cert.classical_signature") and finding.algorithm
        ),
        None,
    )


def _weak_algorithms(findings: list[Finding], evidence: list[Evidence]) -> tuple[str, ...]:
    """Return algorithm names attached to explicit weak-algorithm findings."""
    weak_evidence_ids = {
        evidence_id
        for finding in findings
        if ".weak" in finding.finding_type or ".weak" in finding.rule_id
        for evidence_id in finding.evidence_ids
    }
    names = (
        item.negotiated_group or item.algorithm for item in evidence if item.id in weak_evidence_ids
    )
    return tuple(dict.fromkeys(name for name in names if name is not None))
