# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Prisma CSPM CSV adapter for ArcherySec and CSV-based tools.

    ScanResult → finding and primary evidence → Prisma row for ArcherySec

Schema derived from ArcherySec's prisma_cloud_csv.py parser:
https://github.com/archerysec/archerysec/blob/master/scanners/scanner_parser/cloud_scanner/prisma_cloud_csv.py

Extended with comprehensive 1:1 field mapping from ScanResult/JSON for
full Finding, Evidence, Target, Scan, and Summary export.
"""

from __future__ import annotations

import csv
import sys
from enum import Enum
from typing import IO, TYPE_CHECKING

from qureddy.core.ids import require_finding_hash

if TYPE_CHECKING:
    from qureddy.core.models import Finding, ScanResult

# Column order: Prisma CSPM core (13) + QuReddy Finding + Evidence + Target + Scan + Summary
PRISMA_COLUMNS = (
    # --- Prisma CSPM core (13 columns) ---
    "Policy Name",
    "Policy Type",
    "Policy Severity",
    "Resource Name",
    "Resource ID",
    "Cloud Type",
    "Cloud Account Name",
    "Cloud Account Id",
    "Region",
    "Description",
    "Recommendation",
    "Alert Status",
    "Alert Time",
    # --- QuReddy Finding fields ---
    "finding_id",
    "finding_hash",
    "asset_id",
    "evidence_ids",
    "rule_id",
    "finding_type",
    "title",
    "severity",
    "readiness",
    "confidence",
    "runtime",
    "algorithm",
    "primitive",
    "parameter_set_identifier",
    "key_size",
    "protocol",
    "protocol_version",
    "negotiated_group",
    "bom_ref",
    "oid",
    "nist_quantum_security_level",
    "classical_security_level",
    "classification_status",
    "ike_exchange_mode",
    "ike_exchange_modes",
    "transport",
    "probe_state",
    "attempt_number",
    "return_code",
    "duration_ms",
    "probe_identity",
    "protocol_identifiers",
    "cwe_ids",
    "references",
    "remediation",
    "cvss_score",
    "cvss_metrics",
    # --- Evidence fields (from primary linked evidence) ---
    "evidence_id",
    "evidence_identity_hash",
    "evidence_asset_id",
    "evidence_type",
    "observation_type",
    "evidence_source",
    "evidence_runtime",
    "evidence_protocol",
    "evidence_protocol_version",
    "cipher_suite",
    "evidence_algorithm",
    "evidence_primitive",
    "evidence_oid",
    "evidence_parameter_set_identifier",
    "evidence_nist_quantum_security_level",
    "evidence_classical_security_level",
    "evidence_classification_status",
    "evidence_negotiated_group",
    "handshake_signature",
    "handshake_hash",
    "key_bits",
    "public_key",
    "public_key_format",
    "server_software",
    "server_version",
    "probe_role",
    "expected_group",
    "evidence_ike_exchange_mode",
    "evidence_transport",
    "evidence_probe_state",
    "evidence_attempt_number",
    "evidence_return_code",
    "evidence_duration_ms",
    "evidence_probe_identity",
    "evidence_protocol_identifiers",
    "ike_group_id",
    "probe_result",
    "failure_category",
    "evidence_confidence",
    "notes",
    # --- Certificate fields (from evidence.certificate) ---
    "certificate_subject",
    "certificate_issuer",
    "certificate_not_valid_before",
    "certificate_not_valid_after",
    "certificate_serial_number",
    "certificate_signature_algorithm",
    "certificate_public_key_algorithm",
    "certificate_public_key_bits",
    "certificate_is_self_signed",
    "certificate_is_post_quantum_signature",
    "certificate_role",
    "certificate_chain_wire_index",
    "certificate_chain_display_index",
    "certificate_chain_root_status",
    # --- Target fields ---
    "target_original_input",
    "target_host",
    "target_port",
    "target_sni",
    "target_scheme",
    "target_starttls_mode",
    "target_subject",
    "target_locator",
    # --- Scan metadata ---
    "scan_id",
    "scan_started_at",
    "scan_completed_at",
    "scanner_name",
    "scanner_version",
    "scan_status",
    "scan_transport_mode",
    "scan_starttls_mode",
    "scan_total_attempts",
    "provenance_distribution",
    "provenance_source_revision",
    "provenance_source_dirty",
    "provenance_container_digest",
    # --- Summary fields ---
    "summary_target",
    "summary_finding_count",
    "summary_highest_severity",
    "summary_readiness",
    "summary_transport_mode",
    "summary_starttls_mode",
    "nist_levels_negotiated",
    "nist_levels_best_offered",
    "nist_levels_floor",
    "nist_quantum_security_levels",
    "nist_quantum_security_level_max",
    "summary_failure_category",
    "quscore_score",
    "quscore_rating",
    "quscore_reason",
)


def _serialize(value: object) -> str:
    """Serialize a value to a CSV-safe string."""
    if value is None:
        return ""
    if isinstance(value, Enum):
        return str(value.value)
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, tuple)):
        return " ".join(_serialize(item) for item in value)
    return str(value)


def _build_description(result: ScanResult, finding: Finding) -> str:
    """Build description with structured suffix for high-signal fields."""
    parts = [finding.description]
    tags = []
    # QuScore at start for visibility
    quscore = getattr(result.summary, "quscore", None)
    if quscore:
        score = getattr(quscore, "score", None)
        rating = getattr(quscore, "rating", None)
        if score is not None and rating:
            tags.append(f"QuScore:{score}/{rating}")
    if finding.rule_id:
        tags.append(f"rule:{finding.rule_id}")
    if finding.cwe_ids:
        tags.append(" ".join(finding.cwe_ids))
    if finding.readiness:
        tags.append(f"readiness:{finding.readiness.value}")
    if tags:
        parts.append(f" [{' | '.join(tags)}]")
    return "".join(parts)


def _finding_to_row(result: ScanResult, finding: Finding) -> dict[str, str]:
    """Map a QuReddy finding to a comprehensive CSV row."""
    # Look up primary evidence by first evidence_id
    primary_evidence = None
    if finding.evidence_ids:
        evidence_map = {e.id: e for e in result.evidence}
        primary_evidence = evidence_map.get(finding.evidence_ids[0])

    # Extract certificate details from evidence
    cert = primary_evidence.certificate if primary_evidence else None
    chain = cert.chain if cert else None

    # Extract quscore
    quscore = getattr(result.summary, "quscore", None)
    nist_levels = result.summary.nist_levels

    # Extract provenance
    prov = result.scan.provenance

    row: dict[str, str] = {
        # --- Prisma CSPM core (13 columns) ---
        # Prisma matches on Policy Name and ignores the extended finding_hash.
        # Keep same-size key rotations distinct on a single domain (#1575).
        "Policy Name": f"{finding.title} [{require_finding_hash(finding)}]"
        if finding.dkim
        else finding.title,
        "Policy Type": "Email" if result.target.scheme == "email" else "Network",
        "Policy Severity": finding.severity.value,
        "Resource Name": result.target.host,
        "Resource ID": result.target.locator,
        "Cloud Type": "external",
        "Cloud Account Name": "QuReddy Scan",
        "Cloud Account Id": result.scan.scan_id,
        "Region": "global",
        "Description": _build_description(result, finding),
        "Recommendation": finding.remediation or "",
        "Alert Status": "Open",
        "Alert Time": result.scan.completed_at.isoformat(),
        # --- QuReddy Finding fields ---
        "finding_id": finding.id,
        "finding_hash": _serialize(finding.finding_hash),
        "asset_id": finding.asset_id,
        "evidence_ids": _serialize(finding.evidence_ids),
        "rule_id": finding.rule_id,
        "finding_type": finding.finding_type,
        "title": finding.title,
        "severity": _serialize(finding.severity),
        "readiness": _serialize(finding.readiness),
        "confidence": _serialize(finding.confidence),
        "runtime": _serialize(finding.runtime),
        "algorithm": _serialize(finding.algorithm),
        "primitive": _serialize(finding.primitive),
        "parameter_set_identifier": _serialize(finding.parameter_set_identifier),
        "key_size": _serialize(finding.key_size),
        "protocol": finding.protocol,
        "protocol_version": _serialize(finding.protocol_version),
        "negotiated_group": _serialize(finding.negotiated_group),
        "bom_ref": _serialize(finding.bom_ref),
        "oid": _serialize(finding.oid),
        "nist_quantum_security_level": _serialize(finding.nist_quantum_security_level),
        "classical_security_level": _serialize(finding.classical_security_level),
        "classification_status": _serialize(finding.classification_status),
        "ike_exchange_mode": _serialize(finding.ike_exchange_mode),
        "ike_exchange_modes": _serialize(finding.ike_exchange_modes),
        "transport": _serialize(finding.transport),
        "probe_state": _serialize(finding.probe_state),
        "attempt_number": _serialize(finding.attempt_number),
        "return_code": _serialize(finding.return_code),
        "duration_ms": _serialize(finding.duration_ms),
        "probe_identity": _serialize(finding.probe_identity),
        "protocol_identifiers": _serialize(finding.protocol_identifiers),
        "cwe_ids": _serialize(finding.cwe_ids),
        "references": _serialize(finding.references),
        "remediation": _serialize(finding.remediation),
        "cvss_score": _serialize(finding.cvss_score),
        "cvss_metrics": _serialize(finding.cvss_metrics),
        # --- Evidence fields ---
        "evidence_id": primary_evidence.id if primary_evidence else "",
        "evidence_identity_hash": _serialize(primary_evidence.identity_hash) if primary_evidence else "",
        "evidence_asset_id": primary_evidence.asset_id if primary_evidence else "",
        "evidence_type": primary_evidence.evidence_type if primary_evidence else "",
        "observation_type": _serialize(primary_evidence.observation_type) if primary_evidence else "",
        "evidence_source": primary_evidence.source if primary_evidence else "",
        "evidence_runtime": _serialize(primary_evidence.runtime) if primary_evidence else "",
        "evidence_protocol": primary_evidence.protocol if primary_evidence else "",
        "evidence_protocol_version": _serialize(primary_evidence.protocol_version) if primary_evidence else "",
        "cipher_suite": _serialize(primary_evidence.cipher_suite) if primary_evidence else "",
        "evidence_algorithm": _serialize(primary_evidence.algorithm) if primary_evidence else "",
        "evidence_primitive": _serialize(primary_evidence.primitive) if primary_evidence else "",
        "evidence_oid": _serialize(primary_evidence.oid) if primary_evidence else "",
        "evidence_parameter_set_identifier": _serialize(primary_evidence.parameter_set_identifier) if primary_evidence else "",
        "evidence_nist_quantum_security_level": _serialize(primary_evidence.nist_quantum_security_level) if primary_evidence else "",
        "evidence_classical_security_level": _serialize(primary_evidence.classical_security_level) if primary_evidence else "",
        "evidence_classification_status": _serialize(primary_evidence.classification_status) if primary_evidence else "",
        "evidence_negotiated_group": _serialize(primary_evidence.negotiated_group) if primary_evidence else "",
        "handshake_signature": _serialize(primary_evidence.handshake_signature) if primary_evidence else "",
        "handshake_hash": _serialize(primary_evidence.handshake_hash) if primary_evidence else "",
        "key_bits": _serialize(primary_evidence.key_bits) if primary_evidence else "",
        "public_key": _serialize(primary_evidence.public_key) if primary_evidence else "",
        "public_key_format": _serialize(primary_evidence.public_key_format) if primary_evidence else "",
        "server_software": _serialize(primary_evidence.server_software) if primary_evidence else "",
        "server_version": _serialize(primary_evidence.server_version) if primary_evidence else "",
        "probe_role": _serialize(primary_evidence.probe_role) if primary_evidence else "",
        "expected_group": _serialize(primary_evidence.expected_group) if primary_evidence else "",
        "evidence_ike_exchange_mode": _serialize(primary_evidence.ike_exchange_mode) if primary_evidence else "",
        "evidence_transport": _serialize(primary_evidence.transport) if primary_evidence else "",
        "evidence_probe_state": _serialize(primary_evidence.probe_state) if primary_evidence else "",
        "evidence_attempt_number": _serialize(primary_evidence.attempt_number) if primary_evidence else "",
        "evidence_return_code": _serialize(primary_evidence.return_code) if primary_evidence else "",
        "evidence_duration_ms": _serialize(primary_evidence.duration_ms) if primary_evidence else "",
        "evidence_probe_identity": _serialize(primary_evidence.probe_identity) if primary_evidence else "",
        "evidence_protocol_identifiers": _serialize(primary_evidence.protocol_identifiers) if primary_evidence else "",
        "ike_group_id": _serialize(primary_evidence.ike_group_id) if primary_evidence else "",
        "probe_result": _serialize(primary_evidence.probe_result) if primary_evidence else "",
        "failure_category": _serialize(primary_evidence.failure_category) if primary_evidence else "",
        "evidence_confidence": _serialize(primary_evidence.confidence) if primary_evidence else "",
        "notes": _serialize(primary_evidence.notes) if primary_evidence else "",
        # --- Certificate fields ---
        "certificate_subject": cert.subject if cert else "",
        "certificate_issuer": cert.issuer if cert else "",
        "certificate_not_valid_before": _serialize(cert.not_valid_before) if cert else "",
        "certificate_not_valid_after": _serialize(cert.not_valid_after) if cert else "",
        "certificate_serial_number": cert.serial_number if cert else "",
        "certificate_signature_algorithm": cert.signature_algorithm if cert else "",
        "certificate_public_key_algorithm": _serialize(cert.public_key_algorithm) if cert else "",
        "certificate_public_key_bits": _serialize(cert.public_key_bits) if cert else "",
        "certificate_is_self_signed": _serialize(cert.is_self_signed) if cert else "",
        "certificate_is_post_quantum_signature": _serialize(cert.is_post_quantum_signature) if cert else "",
        "certificate_role": _serialize(cert.certificate_role) if cert else "",
        "certificate_chain_wire_index": _serialize(chain.wire_index) if chain else "",
        "certificate_chain_display_index": _serialize(chain.display_index) if chain else "",
        "certificate_chain_root_status": _serialize(chain.root_status) if chain else "",
        # --- Target fields ---
        "target_original_input": result.target.original_input,
        "target_host": result.target.host,
        "target_port": _serialize(result.target.port),
        "target_sni": _serialize(result.target.sni),
        "target_scheme": result.target.scheme,
        "target_starttls_mode": _serialize(result.target.starttls_mode),
        "target_subject": _serialize(result.target.subject),
        "target_locator": result.target.locator,
        # --- Scan metadata ---
        "scan_id": result.scan.scan_id,
        "scan_started_at": result.scan.started_at.isoformat(),
        "scan_completed_at": result.scan.completed_at.isoformat(),
        "scanner_name": result.scan.scanner_name,
        "scanner_version": result.scan.scanner_version,
        "scan_status": result.scan.status,
        "scan_transport_mode": _serialize(result.scan.transport_mode),
        "scan_starttls_mode": _serialize(result.scan.starttls_mode),
        "scan_total_attempts": str(result.scan.total_attempts),
        "provenance_distribution": prov.distribution if prov else "",
        "provenance_source_revision": _serialize(prov.source_revision) if prov else "",
        "provenance_source_dirty": _serialize(prov.source_dirty) if prov else "",
        "provenance_container_digest": _serialize(prov.container_digest) if prov else "",
        # --- Summary fields ---
        "summary_target": result.summary.target,
        "summary_finding_count": str(result.summary.finding_count),
        "summary_highest_severity": _serialize(result.summary.highest_severity),
        "summary_readiness": _serialize(result.summary.readiness),
        "summary_transport_mode": _serialize(result.summary.transport_mode),
        "summary_starttls_mode": _serialize(result.summary.starttls_mode),
        "nist_levels_negotiated": _serialize(nist_levels.negotiated) if nist_levels else "",
        "nist_levels_best_offered": _serialize(nist_levels.best_offered) if nist_levels else "",
        "nist_levels_floor": _serialize(nist_levels.floor) if nist_levels else "",
        "nist_quantum_security_levels": _serialize(result.summary.nist_quantum_security_levels),
        "nist_quantum_security_level_max": _serialize(result.summary.nist_quantum_security_level_max),
        "summary_failure_category": _serialize(result.summary.failure_category),
        "quscore_score": _serialize(getattr(quscore, "score", None)) if quscore else "",
        "quscore_rating": _serialize(getattr(quscore, "rating", None)) if quscore else "",
        "quscore_reason": _serialize(result.summary.quscore_reason),
    }
    return row


def render_prisma_csv(result: ScanResult, stream: IO[str] | None = None) -> None:
    """Emit findings as Prisma CSPM CSV for ArcherySec import.

    Each finding becomes one CSV row. The header row is always written,
    even when there are no findings (empty scan produces header-only CSV).
    """
    target = stream if stream is not None else sys.stdout
    writer = csv.DictWriter(target, fieldnames=PRISMA_COLUMNS, extrasaction="ignore")
    writer.writeheader()
    for finding in result.findings:
        writer.writerow(_finding_to_row(result, finding))
