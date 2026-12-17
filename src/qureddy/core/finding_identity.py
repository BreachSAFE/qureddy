# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Stable semantic identity for findings across repeated scans."""

from __future__ import annotations

import hashlib
import json
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from qureddy.core.models import Finding, ScanTarget


def finding_hash(target: ScanTarget, finding: Finding) -> str:
    """Return the canonical finding hash for legacy callers.

    ``target`` remains in this compatibility signature for callers that build
    pre-canonical fixtures. Production findings already carry ``asset_id`` and
    are hashed by the shared core helper, so output adapters do not own a
    second identity algorithm (#1331).
    """
    if finding.finding_hash:
        return finding.finding_hash
    if finding.asset_id:
        identity = {
            "scheme": target.scheme,
            "host": target.host.casefold(),
            "port": target.port,
            "sni": target.sni.casefold() if target.sni else None,
            "subject": target.subject,
            "rule_id": finding.rule_id,
            "protocol_version": finding.protocol_version,
            "algorithm": finding.algorithm,
            "negotiated_group": finding.negotiated_group,
            "primitive": finding.primitive,
            "parameter_set_identifier": finding.parameter_set_identifier,
            "key_size": finding.key_size,
            "oid": finding.oid,
        }
        if finding.runtime is not None:
            identity["runtime"] = finding.runtime
        canonical = json.dumps(identity, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    # The model requires asset_id, but retain the explicit parameter in the
    # compatibility boundary so a malformed legacy object fails clearly.
    raise ValueError(f"finding {finding.id!r} has no asset_id for identity")
