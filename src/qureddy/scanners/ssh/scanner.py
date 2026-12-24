# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""SSH scanner orchestrator: probe -> classify -> ScanResult (reuses core models)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING, TypedDict

from qureddy.core.contracts import Scanner
from qureddy.core.ids import canonicalize_scan_result, new_id, scan_id
from qureddy.core.models import (
    Asset,
    Confidence,
    Evidence,
    FailureCategory,
    Finding,
    ObservationType,
    Readiness,
    ScanResult,
    ScanTarget,
    Severity,
)
from qureddy.scanners.common.assets import build_endpoint_asset
from qureddy.scanners.common.metadata import build_scan_metadata
from qureddy.scanners.common.posture import build_scan_summary
from qureddy.scanners.ssh import classify
from qureddy.scanners.ssh._identity import server_identity_observations
from qureddy.scanners.ssh._observations import (
    ssh_offered_evidence,
    ssh_weak_finding,
    terrapin_observation,
    weak_kex_finding_from_evidence,
)
from qureddy.scanners.ssh.probe import read_kexinit_offer

if TYPE_CHECKING:
    from qureddy.core.errors import SSHProbeError

_DEFAULT_SSH_PORT = 22


class _KexClassification(TypedDict):
    primitive: str | None
    parameter_set_identifier: str | None
    nist_quantum_security_level: int | None


def _kex_classification(name: str) -> _KexClassification:
    """Return Finding fields derived from the shared KEX classifier."""
    profile = classify.classify_kex(name)
    return {
        "primitive": profile.primitive if profile is not None else None,
        "parameter_set_identifier": (
            profile.parameter_set_identifier if profile is not None else None
        ),
        "nist_quantum_security_level": (
            profile.nist_quantum_security_level if profile is not None else None
        ),
    }


def build_ssh_failure_result(
    target: ScanTarget,
    error: SSHProbeError,
    *,
    cleaned_error: str,
    started_at: datetime | None = None,
    completed_at: datetime | None = None,
) -> ScanResult:
    """Build a structured result for an SSH probe failure."""
    started = started_at or datetime.now(UTC)
    completed = completed_at or datetime.now(UTC)
    failure_category = (
        FailureCategory.TARGET_CONNECT_FAILED
        if isinstance(error.__cause__, OSError | TimeoutError)
        else FailureCategory.PARSE_AMBIGUOUS
    )
    asset = build_endpoint_asset(target, asset_type="ssh.endpoint", protocol="ssh")
    evidence = Evidence(
        id=new_id("ev"),
        asset_id=asset.id,
        evidence_type="ssh.kex",
        observation_type=ObservationType.NOT_TESTABLE,
        source="qureddy.scanners.ssh.probe",
        protocol="ssh",
        failure_category=failure_category,
        notes=(cleaned_error,),
    )
    return canonicalize_scan_result(
        ScanResult(
            scan=build_scan_metadata(
                scan_id=scan_id(target, scanner_name="ssh"),
                started_at=started,
                scanner_name="ssh",
                status=failure_category.value,
                total_attempts=1,
                completed_at=completed,
            ),
            target=target,
            dependencies=(),
            assets=(asset,),
            evidence=(evidence,),
            findings=(),
            summary=build_scan_summary(
                target,
                [],
                [evidence],
                failure_category,
                protocol="ssh",
            ),
        )
    )


def _kex_group_evidence(asset: Asset, group: str, *, is_pq: bool) -> Evidence:
    """One OFFERED evidence record for a single offered KEX group.

    Every offered KEX group becomes evidence (not only the PQ hybrid) so the CBOM
    inventories the full offer the way the TLS path emits every observed group and
    the SSH host-key path emits every host key (#242). The algorithm field carries
    the offered name; ``negotiated_group`` remains unset because KEXINIT is not a
    completed SSH negotiation.
    """
    kind = "PQ hybrid KEX offered" if is_pq else "classical KEX offered"
    return ssh_offered_evidence(
        asset, evidence_type="ssh.kex", name=group, notes=(f"{kind}: {group}",)
    )


def _hybrid_kex_finding(
    asset: Asset, pq: tuple[str, ...], evidence_ids: tuple[str, ...]
) -> Finding:
    """Verdict finding when a PQ-hybrid KEX is offered."""
    return Finding(
        id=new_id("finding"),
        asset_id=asset.id,
        evidence_ids=evidence_ids,
        rule_id="ssh.kex.hybrid_offered",
        finding_type="ssh.kex.hybrid_offered",
        title=f"SSH offers post-quantum hybrid key exchange ({pq[0]})",
        description="The server advertised a hybrid group. The selected exchange is unknown.",
        severity=Severity.INFO,
        readiness=Readiness.UNKNOWN,
        confidence=Confidence.HIGH,
        algorithm=pq[0],
        **_kex_classification(pq[0]),
        protocol="ssh",
    )


def _classical_kex_finding(asset: Asset, evidence_ids: tuple[str, ...]) -> Finding:
    """Verdict finding when confirmed classical KEX is offered without PQ hybrid."""
    return Finding(
        id=new_id("finding"),
        asset_id=asset.id,
        evidence_ids=evidence_ids,
        rule_id="ssh.kex.classical_only",
        finding_type="ssh.kex.classical_offered",
        title="SSH offers classical key exchange only",
        description="No PQ hybrid KEX offered; exposed to harvest-now-decrypt-later.",
        severity=Severity.LOW,
        readiness=Readiness.QUANTUM_VULNERABLE,
        confidence=Confidence.HIGH,
        protocol="ssh",
    )


def _unrecognized_kex_finding(asset: Asset, evidence_ids: tuple[str, ...]) -> Finding:
    """Verdict finding when no recognized KEX is offered (#1514).

    Issue #1514: an empty or unrecognized exchange list should not produce a
    high-confidence classical-only verdict. Use UNKNOWN with LOW confidence.
    """
    return Finding(
        id=new_id("finding"),
        asset_id=asset.id,
        evidence_ids=evidence_ids,
        rule_id="ssh.kex.unrecognized",
        finding_type="ssh.kex.unrecognized",
        title="SSH key exchange algorithm not recognized",
        description="No PQ hybrid or recognized classical KEX was offered; posture unknown.",
        severity=Severity.INFO,
        readiness=Readiness.UNKNOWN,
        confidence=Confidence.LOW,
        protocol="ssh",
    )


def _no_kex_evidence(asset: Asset) -> Evidence:
    """Anchor evidence for a server that offers no KEX name-list at all.

    Carries no ``negotiated_group`` so it is not emitted as a component; it only
    gives the classical-only verdict a valid evidence reference in the degenerate
    empty-offer case (a Finding must cite at least one evidence id).
    """
    return ssh_offered_evidence(asset, evidence_type="ssh.kex", notes=("no KEX groups offered",))


def _classical_alternative_finding(
    asset: Asset, first_classical: str, evidence_ids: tuple[str, ...]
) -> Finding:
    """Record classical KEX offered alongside a PQ hybrid downgrade path."""
    return Finding(
        id=new_id("finding"),
        asset_id=asset.id,
        evidence_ids=evidence_ids,
        rule_id="ssh.kex.classical_alternative_offered",
        finding_type="ssh.kex.classical_offered",
        title="SSH also offers classical key exchange alongside the PQ hybrid",
        description=(
            "The server offers a PQ hybrid KEX but also lists classical KEX groups. "
            "A client may negotiate a classical group, leaving a harvest-now-"
            "decrypt-later downgrade path."
        ),
        severity=Severity.LOW,
        readiness=Readiness.UNKNOWN,
        confidence=Confidence.HIGH,
        algorithm=first_classical,
        **_kex_classification(first_classical),
        protocol="ssh",
    )


def _hybrid_kex_findings(
    asset: Asset, evidence_by_group: dict[str, Evidence], pq_names: frozenset[str]
) -> list[Finding]:
    """Return hybrid readiness plus any classical downgrade-path finding."""
    pq = tuple(group for group in evidence_by_group if group in pq_names)
    findings = [_hybrid_kex_finding(asset, pq, tuple(evidence_by_group[group].id for group in pq))]
    classical = tuple(
        group
        for group in evidence_by_group
        if group not in pq_names and classify.is_classical_kex(group)
    )
    if classical:
        findings.append(
            _classical_alternative_finding(
                asset,
                classical[0],
                tuple(evidence_by_group[group].id for group in classical),
            )
        )
    return findings


def _kex_observations(
    asset: Asset, algorithms: tuple[str, ...]
) -> tuple[list[Evidence], list[Finding], dict[str, Evidence]]:
    """Emit one evidence per unique offered KEX group plus the readiness verdict.

    The capability verdict is unchanged: a PQ hybrid anywhere in the offer wins
    (#247's widened classifier decides membership); otherwise classical-only. The
    inventory is the full offer, deduped with offer order preserved. Findings use
    explicit ``*_offered`` types so shared posture signals cannot promote KEXINIT
    capability into negotiated protection.

    Issue #1514: an empty or unrecognized KEX list produces an UNKNOWN verdict with
    LOW confidence instead of a high-confidence classical-only finding.

    Returns:
        A tuple of (evidence list, findings list, evidence_by_group dict).
        The dict maps algorithm names to their evidence records for reuse by
        dependent findings like weak_kex (#1518).
    """
    pq_names = frozenset(classify.pq_hybrid_kex(algorithms))
    evidence_by_group: dict[str, Evidence] = {}
    for group in algorithms:
        if group not in evidence_by_group:
            evidence_by_group[group] = _kex_group_evidence(asset, group, is_pq=group in pq_names)
    if pq_names:
        return (
            list(evidence_by_group.values()),
            _hybrid_kex_findings(asset, evidence_by_group, pq_names),
            evidence_by_group,
        )
    evidence = list(evidence_by_group.values()) or [_no_kex_evidence(asset)]
    evidence_ids = tuple(e.id for e in evidence)
    # #1514: require recognized classical KEX for a confident classical verdict.
    if classify.has_recognized_classical_kex(algorithms):
        return evidence, [_classical_kex_finding(asset, evidence_ids)], evidence_by_group
    return evidence, [_unrecognized_kex_finding(asset, evidence_ids)], evidence_by_group


def _host_key_evidence(asset: Asset, algorithm: str) -> tuple[Evidence, bool]:
    """One OFFERED evidence record for a single host-key algorithm.

    Every offered host-key algorithm becomes evidence (not only the weak ones) so
    the CBOM can emit the full observed host-key inventory the way the TLS path
    emits its algorithms. The boolean flags whether this algorithm is weak.
    """
    note = classify.weak_host_key_note(algorithm)
    notes = (f"{algorithm}: {note}",) if note else (f"host-key algorithm offered: {algorithm}",)
    evidence = ssh_offered_evidence(asset, evidence_type="ssh.hostkey", name=algorithm, notes=notes)
    return evidence, note is not None


def _host_key_observations(
    asset: Asset, algorithms: tuple[str, ...]
) -> tuple[list[Evidence], Finding | None]:
    """Evidence for every offered host key, plus a weak finding if any are weak."""
    evidence: list[Evidence] = []
    weak_ids: list[str] = []
    for algorithm in algorithms:
        record, is_weak = _host_key_evidence(asset, algorithm)
        evidence.append(record)
        if is_weak:
            weak_ids.append(record.id)
    if not weak_ids:
        return evidence, None
    weak = classify.weak_host_keys(algorithms)
    finding = ssh_weak_finding(
        asset,
        rule_id="ssh.hostkey.weak",
        finding_type="ssh.hostkey.weak",
        title=f"Weak SSH host-key algorithm offered ({', '.join(weak)})",
        description=(
            "Deprecated or SHA-1 host-key algorithms offered. DSA keys are fixed at "
            "1024-bit; ssh-rsa signs with SHA-1 (RFC 8332). Both are disabled by "
            "default in modern OpenSSH."
        ),
        evidence_ids=tuple(weak_ids),
    )
    return evidence, finding


def _cipher_mac_observations(
    asset: Asset, ciphers: tuple[str, ...], macs: tuple[str, ...]
) -> tuple[list[Evidence], Finding | None]:
    """Evidence for every offered cipher and MAC, plus a weak finding if any are weak (#243).

    Mirrors ``_host_key_observations``: each offered transport algorithm becomes OFFERED
    evidence carrying its own name in ``algorithm`` so the CBOM emits the full inventory
    (previously ciphers/MACs were never collected past the host-key name-list).
    """
    evidence: list[Evidence] = []
    weak_ids: list[str] = []
    weak_names: list[str] = []
    items = (
        *(("ssh.cipher", "cipher", name, classify.weak_cipher_note(name)) for name in ciphers),
        *(("ssh.mac", "MAC", name, classify.weak_mac_note(name)) for name in macs),
    )
    for evidence_type, label, name, note in items:
        notes = (f"{name}: {note}",) if note else (f"{label} offered: {name}",)
        record = ssh_offered_evidence(asset, evidence_type=evidence_type, name=name, notes=notes)
        evidence.append(record)
        if note is not None:
            weak_ids.append(record.id)
            weak_names.append(name)
    if not weak_ids:
        return evidence, None
    finding = ssh_weak_finding(
        asset,
        rule_id="ssh.transport.weak",
        finding_type="ssh.transport.weak",
        title=f"Weak SSH cipher or MAC offered ({', '.join(weak_names)})",
        description=(
            "Deprecated transport algorithms offered. RC4/arcfour and HMAC-MD5 are "
            "broken; 3DES-CBC uses a 64-bit block (SWEET32); HMAC-SHA1 and CBC ciphers "
            "are deprecated in modern OpenSSH."
        ),
        evidence_ids=tuple(weak_ids),
    )
    return evidence, finding


def _compression_observations(asset: Asset, compressions: tuple[str, ...]) -> list[Evidence]:
    """Record every SSH compression name-list entry as offered evidence."""
    evidence: list[Evidence] = []
    for name in compressions:
        note = (
            "SSH transport has no compression"
            if name == "none"
            else f"SSH compression algorithm offered: {name}"
        )
        evidence.append(
            ssh_offered_evidence(
                asset,
                evidence_type="ssh.compression",
                name=name,
                notes=(note,),
            )
        )
    return evidence


def _build_ssh_success_result(
    target: ScanTarget,
    asset: Asset,
    evidence: list[Evidence],
    findings: list[Finding],
    started: datetime,
) -> ScanResult:
    """Build the completed SSH result and deterministic rollup."""
    completed = datetime.now(UTC)

    return canonicalize_scan_result(
        ScanResult(
            scan=build_scan_metadata(
                scan_id=scan_id(target, scanner_name="ssh"),
                started_at=started,
                scanner_name="ssh",
                status="completed",
                total_attempts=1,
                completed_at=completed,
            ),
            target=target,
            dependencies=(),
            assets=(asset,),
            evidence=tuple(evidence),
            findings=tuple(findings),
            summary=build_scan_summary(target, findings, evidence, None, protocol="ssh"),
        )
    )


def _scan_ssh(target: ScanTarget, *, timeout_seconds: int = 8) -> ScanResult:
    """Scan an SSH endpoint for post-quantum readiness. Raises SSHProbeError on probe failure."""
    started = datetime.now(UTC)
    offer = read_kexinit_offer(target.host, target.port, timeout_seconds=timeout_seconds)
    asset = build_endpoint_asset(target, asset_type="ssh.endpoint", protocol="ssh")
    kex_evidence, kex_findings, kex_evidence_by_group = _kex_observations(
        asset, offer.kex_algorithms
    )
    evidence, findings = kex_evidence.copy(), kex_findings.copy()
    evidence.extend(server_identity_observations(asset, offer.server_identity))
    # #1518: reuse existing evidence for weak KEX finding instead of duplicating.
    weak_kex_finding = weak_kex_finding_from_evidence(
        asset, offer.kex_algorithms, kex_evidence_by_group
    )
    if weak_kex_finding is not None:
        findings.append(weak_kex_finding)
    host_key_evidence, weak_host_key_finding = _host_key_observations(
        asset, offer.host_key_algorithms
    )
    evidence.extend(host_key_evidence)
    if weak_host_key_finding is not None:
        findings.append(weak_host_key_finding)
    cipher_mac_evidence, weak_transport_finding = _cipher_mac_observations(
        asset, offer.ciphers, offer.macs
    )
    evidence.extend(cipher_mac_evidence)
    if weak_transport_finding is not None:
        findings.append(weak_transport_finding)
    evidence.extend(_compression_observations(asset, offer.compressions))
    terrapin_evidence, terrapin_finding = terrapin_observation(
        asset,
        strict_kex=offer.strict_kex,
        ciphers=offer.ciphers,
        macs=offer.macs,
    )
    evidence.append(terrapin_evidence)
    findings.append(terrapin_finding)
    return _build_ssh_success_result(target, asset, evidence, findings, started)


class SSHScanner(Scanner[ScanTarget]):
    """Contract adapter for the existing SSH function-based scanner."""

    scanner_name = "ssh"

    def scan(self, target: ScanTarget, *, timeout_seconds: int = 8) -> ScanResult:
        """Collect SSH evidence through the existing function implementation."""
        return _scan_ssh(target, timeout_seconds=timeout_seconds)


def scan_ssh(target: ScanTarget, *, timeout_seconds: int = 8) -> ScanResult:
    """Backward-compatible function entry point for SSH scans."""
    return SSHScanner().scan(target, timeout_seconds=timeout_seconds)
