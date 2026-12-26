# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Stable semantic identity for findings across repeated scans.

Canonical email outcome → finding hash → Nuclei template ID and Prisma policy name.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.email_scope import is_delivery_child
from qureddy.core.ids import finding_identity_hash, require_finding_hash

if TYPE_CHECKING:
    from qureddy.core.models import Asset, Finding, ReportTarget


def email_outcome_hash(finding: Finding, assets: tuple[Asset, ...]) -> str | None:
    """Distinguish conclusions in importers which discard custom metadata."""
    if (
        finding.dkim
        or finding.dmarc_request
        or finding.dmarc_alternatives
        or finding.postmaster
        or finding.protocol == "dns"
        # Same-host batch imports lose the child asset unless its hash is part of the key.
        or (finding.protocol == "email" and is_delivery_child(finding, assets))
        # Format issues can coexist and DANE can change on the same target.
        # Their canonical hashes include the finding type but omit capture times (#1933).
        or finding.rule_id in {"email.dane", "email.format", "email.mta_sts", "email.smtp.session"}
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
