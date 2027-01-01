# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Canonical IKE observations -> policy findings scoped to the cited records."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import date
from typing import Any

from qureddy.core.crypto_catalog import ComponentRole, Protocol
from qureddy.core.crypto_catalog.builtin import IKEV2_KE, builtin_catalog
from qureddy.core.ids import new_id
from qureddy.core.ike import (
    DISCOURAGED_DH_GROUPS,
    NOTIFICATION_RULES,
    PROHIBITED_DH_GROUPS,
    observed_ike,
    recorded_notification,
    reported_ml_kem,
    split_classical_groups,
    weak_ike_transform,
)
from qureddy.core.models import Asset, Evidence, Finding, Readiness, Severity
from qureddy.core.rules import rule_text
from qureddy.scanners.common.metadata import finding_evidence_fields

_RFC8247_DH_REQUIREMENTS = {
    1: ("MUST NOT", "RFC 8247 section 2.4"),
    2: ("SHOULD NOT", "RFC 8247 section 2.4, rfc8247:517"),
    5: ("SHOULD NOT", "RFC 8247 section 2.4"),
    22: ("MUST NOT", "RFC 8247 section 2.4, rfc8247:519"),
    23: ("SHOULD NOT", "RFC 8247 section 2.4"),
    24: ("SHOULD NOT", "RFC 8247 section 2.4"),
}
# The pinned IANA groups exclude reserved and unassigned identifiers.
_CLASSICAL_DH_GROUPS = frozenset({1, 2, 5, *range(14, 35)})


def _finding(
    asset: Asset,
    evidence: Iterable[Evidence],
    *,
    rule_id: str,
    finding_type: str,
    title: str,
    description: str,
    severity: Severity,
    readiness: Readiness,
) -> Finding:
    """Build one finding that can only cite supplied evidence records.

    Ordered records ─┬─▶ shared evidence links and confidence ─┐
                     └─▶ unanimous IKE context ────────────────┴─▶ Finding

    A field that differs across cited records stays ``None``; selecting the
    first record would turn a multi-observation finding into a false claim.
    """
    records = tuple(evidence)
    if not records:
        raise ValueError(f"{rule_id} requires evidence")
    runtimes = {record.runtime or record.source for record in records}
    return Finding(
        id=new_id("finding"),
        **finding_evidence_fields(asset.id, records),
        rule_id=rule_id,
        finding_type=finding_type,
        title=title,
        description=description,
        severity=severity,
        readiness=readiness,
        protocol="ike",
        protocol_version=_unanimous_value(records, "protocol_version"),
        algorithm=None if rule_id in NOTIFICATION_RULES else _unanimous_value(records, "algorithm"),
        runtime=(runtimes.pop() if len(runtimes) == 1 else None),
        key_size=_unanimous_value(records, "key_bits"),
        nist_quantum_security_level=_unanimous_value(records, "nist_quantum_security_level"),
        **_ike_finding_fields(records),
    )


def _ike_finding_fields(records: tuple[Evidence, ...]) -> dict[str, Any]:
    """Carry IKE context only when every supporting record agrees."""
    fields = {
        field: _unanimous_value(records, field)
        for field in (
            "ike_exchange_mode",
            "transport",
            "probe_state",
            "attempt_number",
            "return_code",
            "duration_ms",
            "probe_identity",
        )
    }
    fields["ike_exchange_modes"] = tuple(
        sorted(
            {
                record.ike_exchange_mode
                for record in records
                if record.ike_exchange_mode is not None
            },
            key=lambda mode: mode.value,
        )
    )
    return fields


def _unanimous_value(records: tuple[Evidence, ...], field: str) -> Any:
    """Avoid attributing one probe's context to a multi-probe finding."""
    values = {getattr(record, field) for record in records}
    return next(iter(values)) if len(values) == 1 else None


def responding_modes(evidence: list[Evidence]) -> list[Evidence]:
    """Return clean mode-level observations that prove responder presence."""
    return [
        record
        for record in evidence
        if record.evidence_type == "ike.mode.responded" and observed_ike(record)
    ]


def _installed_sessions(evidence: list[Evidence]) -> list[Evidence]:
    """Only a successfully read local session can corroborate a protocol version."""
    return [row for row in evidence if row.ike_installed and observed_ike(row)]


def _protocol_findings(asset: Asset, evidence: list[Evidence]) -> list[Finding]:
    """Build protocol-version findings from observed responder modes."""
    modes = responding_modes(evidence)
    installed = _installed_sessions(evidence)
    ikev1 = [row for row in modes + installed if row.protocol_version == "IKEv1"]
    findings: list[Finding] = []
    if ikev1:
        findings.append(
            _finding(
                asset,
                ikev1,
                rule_id="ike.v1.present",
                finding_type="ike.protocol.historic",
                title="Deprecated IKEv1 supported",
                description="The recorded exchange confirms IKEv1 support.",
                severity=Severity.HIGH,
                readiness=Readiness.CLASSICALLY_WEAK,
            )
        )
    # A response and an installed Child SA prove different facts, even for one peer.
    for source in (modes, installed):
        ikev2 = [row for row in source if row.protocol_version == "IKEv2"]
        if ikev2:
            findings.append(_v2_finding(asset, ikev2))
    return findings


def _v2_finding(asset: Asset, rows: list[Evidence]) -> Finding:
    """Preserve IKEv2 alongside IKEv1 and label the source of the positive evidence."""
    recorded = all(row.ike_session or row.ike_installed for row in rows)
    rule = "ike.v2.session" if recorded else "ike.v2.tool_reported"
    return _finding(
        asset,
        rows,
        rule_id=rule,
        finding_type="ike.session" if recorded else "ike.responder.tool_reported",
        title="IKEv2 Child SA established" if recorded else rule_text(rule, "headline"),
        description=rule_text(rule, "description"),
        severity=Severity.INFO,
        readiness=Readiness.UNKNOWN,
    )


def _identity_finding(asset: Asset, evidence: list[Evidence]) -> Finding | None:
    """Report an identity only when the adapter emitted exposure evidence."""
    records = [record for record in evidence if record.evidence_type == "ike.identity_exposed"]
    if not records:
        return None
    return _finding(
        asset,
        records,
        rule_id="ike.v1.aggressive.identity_exposed",
        finding_type="ike.aggressive.identity_exposed",
        title="IKEv1 aggressive mode exposed responder identity",
        description=(
            "The probe observed key exchange, nonce, and identity payloads before authentication. "
            "The identity value is intentionally excluded from logs and public evidence."
        ),
        severity=Severity.HIGH,
        readiness=Readiness.CLASSICALLY_WEAK,
    )


def _psk_exposure_finding(asset: Asset, evidence: list[Evidence]) -> Finding | None:
    """Report offline PSK-cracking exposure without retaining the material."""
    records = [record for record in evidence if record.evidence_type == "ike.psk_hash_exposed"]
    if not records:
        return None
    return _finding(
        asset,
        records,
        rule_id="ike.v1.aggressive.psk_hash_exposed",
        finding_type="ike.aggressive.psk_hash_exposed",
        title="IKEv1 Aggressive Mode PSK hash exposed",
        description=(
            "The response contained parameters sufficient for offline PSK guessing. "
            "Values are omitted from scan output."
        ),
        severity=Severity.HIGH,
        readiness=Readiness.CLASSICALLY_WEAK,
    )


def _prohibited_transport_finding(asset: Asset, records: list[Evidence]) -> Finding | None:
    """Build the RFC 8247 prohibited-transform finding when evidence exists."""
    if not records:
        return None
    names = sorted({record.algorithm or "unknown" for record in records})
    return _finding(
        asset,
        records,
        rule_id="ike.transport.prohibited",
        finding_type="ike.transport.weak",
        title=f"Prohibited IKE algorithm reported ({', '.join(names)})",
        description=(
            "The tool reported an encryption, PRF, or integrity algorithm that RFC 8247 marks "
            "MUST NOT for IKEv2. IKEv1 remains Historic under RFC 9395."
        ),
        severity=Severity.HIGH,
        readiness=Readiness.CLASSICALLY_WEAK,
    )


def _legacy_transport_finding(asset: Asset, records: list[Evidence]) -> Finding | None:
    """Build the legacy 3DES finding when evidence exists."""
    if not records:
        return None
    return _finding(
        asset,
        records,
        rule_id="ike.transport.legacy_3des",
        finding_type="ike.transport.weak",
        title="Legacy 3DES algorithm reported",
        description=(
            "The tool reported 3DES. RFC 8247 downgraded ENCR_3DES to MAY for IKEv2; "
            "its 64-bit block size warrants migration to an AEAD algorithm."
        ),
        severity=Severity.MEDIUM,
        readiness=Readiness.CLASSICALLY_WEAK,
    )


def _transport_findings(asset: Asset, evidence: list[Evidence]) -> list[Finding]:
    """Classify reported encryption, PRF, and integrity transforms."""
    prohibited = [r for r in evidence if weak_ike_transform(r) == "ike.transport.prohibited"]
    legacy = [r for r in evidence if weak_ike_transform(r) == "ike.transport.legacy_3des"]
    candidates = (
        _prohibited_transport_finding(asset, prohibited),
        _legacy_transport_finding(asset, legacy),
    )
    return [finding for finding in candidates if finding is not None]


def _weak_dh_finding(asset: Asset, records: list[Evidence], *, prohibited: bool) -> Finding | None:
    """Build one severity-calibrated weak Diffie-Hellman finding."""
    if not records:
        return None
    identifiers = _sorted_group_identifiers(records)
    versions = {record.protocol_version for record in records}
    if versions == {"IKEv2"}:
        requirements = "; ".join(
            f"Group {identifier}: {_RFC8247_DH_REQUIREMENTS[int(identifier)][0]} "
            f"({_RFC8247_DH_REQUIREMENTS[int(identifier)][1]})"
            for identifier in identifiers
            if int(identifier) in _RFC8247_DH_REQUIREMENTS
        )
        description = f"{requirements} for IKEv2. "
    else:
        description = "The tool-reported transform is a weak classical Diffie-Hellman group. "
    return _finding(
        asset,
        records,
        rule_id="ike.dh.weak",
        finding_type="ike.kex.weak",
        title=f"Weak IKE Diffie-Hellman group reported ({', '.join(identifiers)})",
        description=f"{description}This tool-reported transform does not prove final negotiation.",
        severity=Severity.HIGH if prohibited else Severity.MEDIUM,
        readiness=Readiness.CLASSICALLY_WEAK,
    )


def _pq_dh_finding(asset: Asset, matches: list[tuple[Evidence, str]]) -> Finding | None:
    """Inventory reported ML-KEM identifiers without upgrading readiness."""
    if not matches:
        return None
    labels = sorted({label for _, label in matches})
    return _finding(
        asset,
        [record for record, _ in matches],
        rule_id="ike.pq.transform_reported",
        finding_type="ike.pq.tool_reported",
        title=f"ML-KEM transform identifier reported ({', '.join(labels)})",
        description=(
            "The identifier is recorded verbatim. draft-ietf-ipsecme-ikev2-mlkem-09 is not "
            "an RFC, and stock ike-scan cannot prove RFC 9370 additional key exchange completion. "
            "Readiness and HNDL exposure stay unknown."
        ),
        severity=Severity.INFO,
        readiness=Readiness.UNKNOWN,
    )


def _nist_finding(asset: Asset, records: list[Evidence], group: int, as_of: date) -> Finding | None:
    """Resolve the selected IKEv2 group against the snapshot used for the CBOM."""
    catalog = builtin_catalog()
    entry = catalog.resolve_entry(Protocol.IKE, IKEV2_KE, str(group))
    if entry is None or len(entry.algorithms) != 1:
        return None
    use = entry.algorithms[0]
    if use.role is not ComponentRole.KEY_ESTABLISHMENT:
        return None
    algorithm = catalog.algorithms_by_id[use.algorithm_id]
    operation = "ke-initiate"
    phase = catalog.evaluate(algorithm, operation, as_of=as_of).phase
    if phase is None or phase.status not in {"deprecated", "disallowed"}:
        return None
    severity = entry.severity_for(operation, phase.status)
    default = Severity.HIGH if phase.status == "disallowed" else Severity.MEDIUM
    rule = "ike.kex.nist"
    fields = {"algorithm": algorithm.name, "status": phase.status}
    return _finding(
        asset,
        records,
        rule_id=rule,
        finding_type="ike.kex.classical",
        title=rule_text(rule, "title", group=str(group), **fields),
        description=rule_text(rule, "observation", date=as_of.isoformat(), **fields),
        severity=Severity(severity) if severity else default,
        readiness=Readiness.QUANTUM_VULNERABLE,
    )


def _classical_findings(
    asset: Asset, records: list[Evidence], evidence: list[Evidence], as_of: date | None
) -> list[Finding]:
    """Cite each selection once, using the more specific rule when it applies."""
    selected, reported, multiple = split_classical_groups(records, evidence)
    findings = []
    if reported:
        findings.append(_group_finding(asset, reported, "ike.kex.reported"))
    if multiple:
        findings.append(_group_finding(asset, multiple, "ike.kex.multiple"))
    for (version, group), rows in selected.items():
        if version == "IKEv2" and as_of and (finding := _nist_finding(asset, rows, group, as_of)):
            findings.append(finding)
        else:
            findings.append(_group_finding(asset, rows, "ike.kex.classical"))
    return findings


def _group_finding(asset: Asset, records: list[Evidence], rule: str) -> Finding:
    """An additional selection leaves the completed exchange unresolved."""
    multiple = rule == "ike.kex.multiple"
    return _finding(
        asset,
        records,
        rule_id=rule,
        finding_type=rule if multiple else "ike.kex.classical",
        title=rule_text(rule, "title", groups=", ".join(_sorted_group_identifiers(records))),
        description=rule_text(rule, "description"),
        severity=Severity.LOW if rule == "ike.kex.classical" else Severity.INFO,
        readiness=Readiness.UNKNOWN if multiple else Readiness.QUANTUM_VULNERABLE,
    )


def _group_records(evidence: list[Evidence]) -> list[Evidence]:
    """Return tool-reported IKE key-exchange records."""
    return [record for record in evidence if record.evidence_type == "ike.dh_group"]


def _sorted_group_identifiers(records: list[Evidence]) -> list[str]:
    """Return unique numeric group identifiers in numeric order."""
    identifiers = {record.ike_group_id for record in records if record.ike_group_id is not None}
    return [str(identifier) for identifier in sorted(identifiers)]


def _partition_groups(
    groups: list[Evidence],
) -> tuple[list[Evidence], list[Evidence], list[Evidence], list[tuple[Evidence, str]]]:
    """Partition group evidence across independent policy axes."""
    prohibited: list[Evidence] = []
    discouraged: list[Evidence] = []
    classical: list[Evidence] = []
    post_quantum: list[tuple[Evidence, str]] = []
    for record in groups:
        identifier = record.ike_group_id
        if identifier in PROHIBITED_DH_GROUPS:
            prohibited.append(record)
        if identifier in DISCOURAGED_DH_GROUPS:
            discouraged.append(record)
        if identifier in _CLASSICAL_DH_GROUPS:
            classical.append(record)
        if name := reported_ml_kem(record):
            post_quantum.append((record, name))
    return prohibited, discouraged, classical, post_quantum


def _dh_findings(asset: Asset, evidence: list[Evidence], as_of: date | None) -> list[Finding]:
    """Build separate quantum, weak-classical, and PQ inventory findings."""
    groups = _group_records(evidence)
    prohibited, discouraged, classical, post_quantum = _partition_groups(groups)
    candidates = (
        *_classical_findings(asset, classical, evidence, as_of),
        _weak_dh_finding(asset, prohibited + discouraged, prohibited=bool(prohibited)),
        _pq_dh_finding(asset, post_quantum),
    )
    return [finding for finding in candidates if finding is not None]


def _notify_findings(asset: Asset, evidence: list[Evidence]) -> list[Finding]:
    """Only group records with the same meaning. Notifications never identify a cipher."""
    grouped: dict[str, list[Evidence]] = {}
    for row in evidence:
        if rule := recorded_notification(row):
            grouped.setdefault(rule, []).append(row)
    return [
        _finding(
            asset,
            records,
            rule_id=rule,
            finding_type=rule,
            title=rule_text(rule, "title"),
            description=rule_text(rule, "description"),
            severity=Severity.INFO,
            readiness=Readiness.UNKNOWN,
        )
        for rule, records in grouped.items()
    ]


def classify_ike(
    asset: Asset, evidence: list[Evidence], *, as_of: date | None = None
) -> list[Finding]:
    """Return IKE findings with classical hygiene separated from quantum posture."""
    findings = _protocol_findings(asset, evidence)
    findings.extend(_transport_findings(asset, evidence))
    findings.extend(_dh_findings(asset, evidence, as_of))
    for optional in (
        _identity_finding(asset, evidence),
        _psk_exposure_finding(asset, evidence),
    ):
        if optional is not None:
            findings.append(optional)
    findings.extend(_notify_findings(asset, evidence))
    return findings
