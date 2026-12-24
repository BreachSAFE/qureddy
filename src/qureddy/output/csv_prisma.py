# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Prisma CSPM CSV adapter for ArcherySec and CSV-based tools.

Emits findings in Prisma Cloud Security Posture Management format,
compatible with ArcherySec's cloud scanner import.

Schema derived from ArcherySec's prisma_cloud_csv.py parser:
https://github.com/archerysec/archerysec/blob/master/scanners/scanner_parser/cloud_scanner/prisma_cloud_csv.py
"""

from __future__ import annotations

import csv
import sys
from typing import IO, TYPE_CHECKING

if TYPE_CHECKING:
    from qureddy.core.models import Finding, ScanResult

# Column order matches ArcherySec's expected Prisma CSPM CSV schema
PRISMA_COLUMNS = (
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
)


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
    """Map a QuReddy finding to a Prisma CSPM CSV row."""
    return {
        "Policy Name": finding.title,
        "Policy Type": "Network",  # TLS/SSH/IKE are network protocol scans
        "Policy Severity": finding.severity.value,
        "Resource Name": result.target.host,
        "Resource ID": result.target.locator,
        "Cloud Type": "external",  # External scan, not a cloud provider
        "Cloud Account Name": "QuReddy Scan",
        "Cloud Account Id": result.scan.scan_id,
        "Region": "global",
        "Description": _build_description(result, finding),
        "Recommendation": finding.remediation or "",
        "Alert Status": "Open",
        "Alert Time": result.scan.completed_at.isoformat(),
    }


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
