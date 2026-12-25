# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Stable semantic identity for findings across repeated scans."""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.ids import finding_identity_hash, require_finding_hash

if TYPE_CHECKING:
    from qureddy.core.models import Finding, ReportTarget


def email_outcome_hash(finding: Finding) -> str | None:
    """Distinguish conclusions in importers which discard custom metadata."""
    if (
        finding.dkim
        or finding.dmarc_request
        or finding.postmaster
        or finding.protocol == "dns"
        or finding.rule_id in {"email.smtp.session", "email.mta_sts"}
    ):
        return require_finding_hash(finding)
    return None


def finding_hash(target: ReportTarget, finding: Finding) -> str:
    """Return the shared canonical finding hash for legacy callers.

    ``target`` remains in this compatibility signature for existing output
    adapters. Identity itself is owned by ``core.ids`` so JSON, JSONL, Nuclei,
    CBOM, and Rich annotations cannot drift (#1331).
    """
    del target
    if finding.finding_hash:
        return finding.finding_hash
    return finding_identity_hash(finding)
