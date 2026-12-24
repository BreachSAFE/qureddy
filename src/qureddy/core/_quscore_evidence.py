# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Find the observations supporting certificate and endpoint score decisions.

Session asset -> observed leaf on that asset -> issuer signature
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING

from ._quscore_tables import compact_label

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
    """Limit a score to observations from a single endpoint.

    Certificate-only scans use ``observed`` rather than ``negotiated`` since
    no protocol handshake occurs. Include them so the cert path runs through
    ``_observed_leaf`` instead of the legacy ``_flat_signature`` fallback.
    """
    return {
        str(row["asset_id"])
        for row in rows
        if row.get("asset_id")
        and row.get("observation_type") in {"negotiated", "offered", "observed"}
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


class EligibilityGap(StrEnum):
    """Name the evidence missing from a score in the highest numerical band."""

    LEAF = "A+ requires an observed ML-DSA-87 leaf key and issuer signature"
    SESSION = "A+ requires ML-KEM-1024, AES-256-GCM and ML-DSA-87 in one TLS 1.3 negotiation"
    PROTOCOL = "A+ requires confirmed rejection of TLS 1.0, TLS 1.1 and TLS 1.2"


def _qualifying_session(row: Mapping[str, object], asset: str) -> bool:
    """Prevent constructing a top-grade stack from independent probe maxima."""
    match row:
        case {
            "asset_id": endpoint,
            "evidence_type": "tls.negotiation",
            "observation_type": "negotiated",
            "protocol_version": "TLSv1.3",
            "negotiated_group": group,
            "cipher_suite": "TLS_AES_256_GCM_SHA384",
            "handshake_signature": signature,
        }:
            return (
                endpoint == asset
                and row.get("failure_category") is None
                and compact_label(group) == "MLKEM1024"
                and compact_label(signature) == "MLDSA87"
            )
    return False


def _confirmed_rejection(row: Mapping[str, object]) -> bool:
    """A failed or unavailable legacy sweep leaves protocol support unknown."""
    return row.get("observation_type") == "not_offered" and row.get("failure_category") is None


def _tls13_only(rows: Sequence[Mapping[str, object]], asset: str) -> bool:
    """Require all three legacy versions to have explicit, consistent negatives."""
    rejected = set()
    for row in rows:
        if row.get("asset_id") != asset:
            continue
        version = row.get("protocol_version")
        if row.get("evidence_type") == "tls.legacy.protocol":
            if not _confirmed_rejection(row):
                return False
            rejected.add(version)
        elif (
            version
            and version != "TLSv1.3"
            and row.get("observation_type") in {"offered", "negotiated"}
        ):
            return False
    return {"TLSv1", "TLSv1.1", "TLSv1.2"}.issubset(rejected)


def eligibility_gap(
    rows: Sequence[Mapping[str, object]], leaf: LeafSignature | None
) -> EligibilityGap | None:
    """Bind the negotiation, separate certificate fetch and legacy sweep by asset."""
    if not leaf or not leaf.asset or compact_label(leaf.key) != "MLDSA87":
        return EligibilityGap.LEAF
    if compact_label(leaf.algorithm) != "MLDSA87":
        return EligibilityGap.LEAF
    if not any(_qualifying_session(row, leaf.asset) for row in rows):
        return EligibilityGap.SESSION
    if not _tls13_only(rows, leaf.asset):
        return EligibilityGap.PROTOCOL
    return None
