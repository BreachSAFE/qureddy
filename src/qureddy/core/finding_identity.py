# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Stable semantic identity for findings across repeated scans."""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.ids import finding_identity_hash

if TYPE_CHECKING:
    from qureddy.core.models import Finding, ScanTarget


def finding_hash(target: ScanTarget, finding: Finding) -> str:
    """Return the shared canonical finding hash for legacy callers.

    ``target`` remains in this compatibility signature for existing output
    adapters. Identity itself is owned by ``core.ids`` so JSON, JSONL, Nuclei,
    CBOM, and Rich annotations cannot drift (#1331).
    """
    del target
    if finding.finding_hash:
        return finding.finding_hash
    return finding_identity_hash(finding)
