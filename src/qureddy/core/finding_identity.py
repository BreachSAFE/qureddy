# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Stable semantic identity for findings across repeated scans."""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.ids import finding_identity_hash

if TYPE_CHECKING:
    from qureddy.core.models import Finding, ScanTarget


def finding_hash(_target: ScanTarget, finding: Finding) -> str:
    """Return the canonical finding hash for legacy callers.

    ``target`` remains in this compatibility signature for callers that build
    pre-canonical fixtures. Production findings already carry ``asset_id`` and
    are hashed by the shared core helper, so output adapters do not own a
    second identity algorithm (#1331).
    """
    if finding.finding_hash:
        return finding.finding_hash
    if finding.asset_id:
        return finding_identity_hash(finding)
    # The model requires asset_id, but retain the explicit parameter in the
    # compatibility boundary so a malformed legacy object fails clearly.
    raise ValueError(f"finding {finding.id!r} has no asset_id for identity")
