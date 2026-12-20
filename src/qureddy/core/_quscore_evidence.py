# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Find the observations supporting certificate and endpoint score decisions.

Session asset -> observed leaf on that asset -> issuer signature
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence


@dataclass(frozen=True, slots=True)
class LeafSignature:
    """Preserve issuer signature and subject key separately for attribution."""

    algorithm: str
    key: str = ""
    asset: str = ""
    source: str | None = None


def _is_leaf(cert: Mapping[str, object]) -> bool:
    """A bundled leaf must be the first certificate in wire order."""
    role = cert.get("certificate_role")
    chain = cert.get("chain")
    if isinstance(chain, dict):
        return chain.get("wire_index") == 0 and role in (None, "leaf")
    return role == "leaf"


def _observed_leaf(row: Mapping[str, object], asset: str) -> LeafSignature | None:
    """Require direct certificate evidence on the scanned endpoint."""
    identity = row.get("asset_id"), row.get("evidence_type"), row.get("observation_type")
    if identity != (asset, "tls.cert.signature", "observed") or row.get("failure_category"):
        return None
    cert = row.get("certificate")
    if not isinstance(cert, dict) or not _is_leaf(cert):
        return None
    signature = cert.get("signature_algorithm")
    if not signature:
        return None
    source = row.get("id")
    return LeafSignature(
        str(signature),
        key=str(cert.get("public_key_algorithm") or ""),
        asset=asset,
        source=str(source) if source else None,
    )


def _flat_signature(rows: Sequence[Mapping[str, object]]) -> LeafSignature | None:
    """Support older calculation inputs that contain bare certificate factors."""
    for row in rows:
        if "evidence_type" in row or "observation_type" in row:
            continue
        signature = row.get("signature_algorithm") or row.get("cert_signature")
        if signature:
            return LeafSignature(str(signature))
    return None


def _session_assets(rows: Sequence[Mapping[str, object]]) -> set[str]:
    """Limit a score to observations from a single endpoint."""
    return {
        str(row["asset_id"])
        for row in rows
        if row.get("asset_id") and row.get("observation_type") in {"negotiated", "offered"}
    }


def leaf_signature(rows: Sequence[Mapping[str, object]]) -> LeafSignature | None:
    """Withhold credit if observations disagree about the leaf or endpoint."""
    assets = _session_assets(rows)
    if not assets:
        return _flat_signature(rows)
    if len(assets) != 1:
        return None
    asset = assets.pop()
    leaves = [leaf for row in rows if (leaf := _observed_leaf(row, asset))]
    if len({(leaf.algorithm, leaf.key) for leaf in leaves}) != 1:
        return None
    return min(leaves, key=lambda leaf: leaf.source or "")
