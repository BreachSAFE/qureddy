# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Prisma CSPM CSV adapter for ArcherySec and CSV-based tools.

    ScanResult → finding and primary evidence → Prisma row for ArcherySec

Schema derived from ArcherySec's prisma_cloud_csv.py parser:
https://github.com/archerysec/archerysec/blob/master/scanners/scanner_parser/cloud_scanner/prisma_cloud_csv.py

Each finding carries its scoped assessment and selected primary evidence.
Scans without findings retain the header and no data rows.
"""

from __future__ import annotations

import csv
import io
import sys
from typing import IO, TYPE_CHECKING

from qureddy.core.finding_identity import email_outcome_hash
from qureddy.output.csv_fields import (
    evidence_fields,
    finding_fields,
    scan_fields,
    score_fields,
    summary_fields,
    target_fields,
)
from qureddy.output.index import in_wire_order, wallet_account

if TYPE_CHECKING:
    from qureddy.core.models import Asset, Evidence, Finding, ScanResult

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


def _quscore_tags(metadata: dict[str, str | int]) -> list[str]:
    """Keep the finding's score scope visible in Prisma's Description column.

    The final bracketed suffix uses pipe-separated key:value tags. The numeric
    result, rating and any limitation also have dedicated columns.
    """
    tags = []
    if "quscore" in metadata:
        # A provisional subtotal has no letter. Prisma may discard the extension columns.
        suffix = f"/{rating}" if (rating := metadata.get("quscore_rating")) else ""
        tags.append(f"QuScore:{metadata['quscore']}{suffix}")
    for key in (
        "quscore_method",
        "quscore_scope",
        "quscore_status",
        "quscore_purpose",
        "quscore_ceiling",
        "quscore_policy_gaps",
        "quscore_budget",
        "quscore_gaps",
        "quscore_publication",
        "quscore_coverage",
        "quscore_readiness",
    ):
        if key in metadata:
            tags.append(f"{key}:{metadata[key]}")
    # Keep the fixed Prisma schema. Only emit contributions measured for this row.
    tags.extend(f"{k}:{v}" for k, v in metadata.items() if k.endswith(("_points", "_units")))
    return tags


def _build_description(finding: Finding, metadata: dict[str, str | int]) -> str:
    """Keep assessment limits and DKIM conclusions visible in the standard Prisma fields."""
    description = finding.description
    # Keep free text outside the final, pipe-delimited tags consumed by importers.
    reason = metadata.get("quscore_reason")
    if isinstance(reason, str) and reason not in description:
        description = f"{description} {reason}"
    tags = _quscore_tags(metadata)
    if finding.rule_id:
        tags.append(f"rule:{finding.rule_id}")
    if finding.dkim:
        tags.extend((f"dkim_policy:{finding.dkim.policy}", f"dkim_verdict:{finding.dkim.verdict}"))
    if finding.cwe_ids:
        tags.append(" ".join(finding.cwe_ids))
    tags.append(f"readiness:{finding.readiness.value}")
    return f"{description} [{' | '.join(tags)}]"


def _policy_name(finding: Finding, assets: tuple[Asset, ...]) -> str:
    """Prisma matches on Policy Name and ignores the extended finding_hash column."""
    if digest := email_outcome_hash(finding, assets):
        return f"{finding.title} [{digest}]"
    return finding.title


def _resource_fields(result: ScanResult) -> dict[str, str]:
    """Keep the provider in target_locator and identify a wallet by its account."""
    if account := wallet_account(result):
        return {"Resource Name": account.display_name, "Resource ID": account.locator}
    return {"Resource Name": result.target.host, "Resource ID": result.target.locator}


def _finding_to_row(
    result: ScanResult, finding: Finding, primary: Evidence | None
) -> dict[str, str]:
    """Bind the Prisma fields and extended finding columns to the same observation."""
    metadata = result.quscore_metadata_for(finding)
    is_email = result.target.scheme == "email"
    return {
        "Policy Name": _policy_name(finding, result.assets),
        "Policy Type": "Email" if is_email else "Network",
        "Policy Severity": finding.severity.value,
        "Cloud Type": "external",
        "Cloud Account Name": "QuReddy Scan",
        # ArcherySec includes this field in its duplicate key. Keep the run ID in scan_id.
        "Cloud Account Id": finding.asset_id,
        "Region": "global",
        "Description": _build_description(finding, metadata),
        "Recommendation": finding.remediation or "",
        "Alert Status": "Open",
        "Alert Time": result.scan.completed_at.isoformat(),
        **finding_fields(finding),
        **evidence_fields(primary),
        **score_fields(metadata),
    }


def certificate_evidence_csv(result: ScanResult) -> str:
    """Preserve multiline PEMs by occurrence without changing Prisma's finding schema."""
    stream = io.StringIO(newline="")
    writer = csv.writer(stream, quoting=csv.QUOTE_ALL)
    writer.writerow(
        (
            "scan_id",
            "asset_id",
            "evidence_id",
            "source_id",
            "wire_index",
            "sha256_fingerprint",
            "public_key_sha256",
            "authority_key_identifier",
            "certificate_pem",
        )
    )
    for item in in_wire_order(result).evidence:
        cert = item.certificate
        if cert and cert.pem:
            writer.writerow(
                (
                    result.scan.scan_id,
                    item.asset_id,
                    item.id,
                    cert.source_id,
                    cert.chain.wire_index if cert.chain else None,
                    cert.sha256_fingerprint,
                    cert.public_key_sha256,
                    cert.authority_key_identifier,
                    cert.pem,
                )
            )
    return stream.getvalue()


def render_prisma_csv(result: ScanResult, stream: IO[str] | None = None) -> None:
    """Write the 140-column header even when there are no findings."""
    target = stream if stream is not None else sys.stdout
    writer = csv.DictWriter(target, fieldnames=PRISMA_COLUMNS)
    writer.writeheader()
    common = (
        target_fields(result.target)
        | scan_fields(result.scan)
        | summary_fields(result.summary)
        | _resource_fields(result)
    )
    evidence = {item.id: item for item in result.evidence}
    # Only offline certificates replace the source resource. A TLS endpoint
    # or a wallet must keep its identity through provider certificate changes.
    certificates: dict[str, dict[str, str]] = {}
    if result.target.scheme == "cert":
        for item in result.evidence:
            if (cert := item.certificate) and (digest := cert.sha256_fingerprint):
                certificates[item.id] = {
                    "Resource Name": cert.subject,
                    "Resource ID": f"cert:sha256:{digest}",
                }
    for finding in result.findings:
        primary = finding.primary_evidence(evidence)
        resource = certificates.get(primary.id, {}) if primary else {}
        writer.writerow(common | resource | _finding_to_row(result, finding, primary))
