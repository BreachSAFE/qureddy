# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Find the observations supporting certificate and endpoint score decisions.

Session asset -> observed leaf on that asset -> issuer signature
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING

from qureddy.core._quscore_certificate import signature_label
from qureddy.core._quscore_tables import compact_label
from qureddy.core.vocabulary import StartTLSMode

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence


@dataclass(frozen=True, slots=True)
class LeafSignature:
    """Preserve issuer signature and subject key separately for attribution."""

    algorithm: str
    key: str
    asset: str
    source: str


def _is_leaf(cert: Mapping[str, object]) -> bool:
    """A bundled leaf must be the first certificate in wire order."""
    if cert.get("is_ca") is True:
        return False
    role = cert.get("certificate_role")
    chain = cert.get("chain")
    if isinstance(chain, dict):
        return chain.get("wire_index") == 0 and role in (None, "leaf")
    return role == "leaf"


def _source_id(row: Mapping[str, object]) -> str | None:
    """Require a referenceable observation for every top-grade condition."""
    source = row.get("id")
    return source if isinstance(source, str) and source.strip() else None


def _observation(row: Mapping[str, object], asset: str) -> dict[str, object] | None:
    """Require direct certificate evidence on the scanned endpoint."""
    identity = row.get("asset_id"), row.get("evidence_type"), row.get("observation_type")
    if identity != (asset, "tls.cert.signature", "observed") or row.get("failure_category"):
        return None
    cert = row.get("certificate")
    return cert if isinstance(cert, dict) and _source_id(row) else None


def _observed_leaf(
    source: str, asset: str, cert: Mapping[str, object], issuers: Sequence[str]
) -> LeafSignature | None:
    """Keep the observed leaf and issuer separate from the handshake signature."""
    if not _is_leaf(cert):
        return None
    signature = cert.get("signature_algorithm")
    if not isinstance(signature, str) or signature.strip().upper() in {"", "UNKNOWN"}:
        return None
    if not (label := signature_label(signature.strip(), cert, issuers)):
        return None
    return LeafSignature(
        label,
        key=str(cert.get("public_key_algorithm") or ""),
        asset=asset,
        source=source,
    )


def _session_assets(rows: Sequence[Mapping[str, object]]) -> set[str]:
    """Include directly observed certificates alongside endpoint negotiations."""
    return {
        str(row["asset_id"])
        for row in rows
        if row.get("asset_id")
        and row.get("observation_type") in {"negotiated", "offered", "observed"}
    }


def leaf_signature(rows: Sequence[Mapping[str, object]]) -> LeafSignature | None:
    """Withhold credit if observations disagree about the leaf or endpoint."""
    assets = _session_assets(rows)
    if len(assets) != 1:
        return None
    asset = assets.pop()
    certificates = [(str(row["id"]), cert) for row in rows if (cert := _observation(row, asset))]
    issuers = [pem for _, cert in certificates if isinstance(pem := cert.get("pem"), str)]
    leaves = [
        leaf
        for source, cert in certificates
        if (leaf := _observed_leaf(source, asset, cert, issuers))
    ]
    if len({(leaf.algorithm, leaf.key) for leaf in leaves}) != 1:
        return None
    return min(leaves, key=lambda leaf: leaf.source)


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
                and _source_id(row) is not None
                and row.get("failure_category") is None
                and compact_label(group) == "MLKEM1024"
                and compact_label(signature) == "MLDSA87"
            )
    return False


def _confirmed_rejection(row: Mapping[str, object]) -> bool:
    """A failed or unavailable legacy sweep leaves protocol support unknown."""
    probe = row.get("probe_result")
    return (
        _source_id(row) is not None
        and row.get("observation_type") == "not_offered"
        and row.get("failure_category") is None
        and (probe is None or (isinstance(probe, dict) and probe.get("failure_category") is None))
    )


_LEGACY_VERSIONS = frozenset({"TLSv1", "TLSv1.1", "TLSv1.2"})


def _upgrade(row: Mapping[str, object]) -> str | None:
    """Resolve a single STARTTLS identifier on a canonical observation."""
    identifiers = row.get("protocol_identifiers")
    if not isinstance(identifiers, list | tuple):
        return None
    modes = [
        item.get("value")
        for item in identifiers
        if isinstance(item, dict) and item.get("namespace") == "starttls"
    ]
    match modes:
        case [str(mode)] if mode in StartTLSMode:
            return mode
    return None


def _unsupported_helper(row: Mapping[str, object]) -> str | None:
    """Only a capability receipt without an attempted protocol can be redundant."""
    if row.get("source") != "qureddy.scanners.tls._legacy_findings":
        return None
    if not str(row.get("runtime")).startswith("openssl-legacy/"):
        return None
    if any(
        row.get(k) is not None for k in ("protocol_version", "failure_category", "probe_result")
    ):
        return None
    mode = _upgrade(row)
    if (
        mode
        and _source_id(row)
        and row.get("notes") == [f"starttls:{mode} — starttls_unsupported_by_runtime"]
    ):
        return mode
    return None


def _sweep_scope(row: Mapping[str, object]) -> tuple[object, object, str | None]:
    """The asset, OpenSSL runtime and STARTTLS mode identify one comparable sweep."""
    return row.get("asset_id"), row.get("runtime"), _upgrade(row)


def _primary_session(row: Mapping[str, object]) -> bool:
    """Anchor rejections to an attributable, successful TLS 1.3 connection."""
    match row:
        case {
            "evidence_type": "tls.negotiation",
            "observation_type": "negotiated",
            "protocol_version": "TLSv1.3",
        }:
            return row.get("failure_category") is None and _source_id(row) is not None
    return False


def _primary_sweep(
    rows: Sequence[Mapping[str, object]],
    checks: Sequence[Mapping[str, object]],
    asset: str,
    mode: str,
) -> bool:
    """Bind every rejection to the same upgrade and runtime as a successful handshake."""
    runtime = checks[0].get("runtime")
    if not isinstance(runtime, str) or not runtime.startswith("openssl/"):
        return False
    scope = asset, runtime, mode
    if any(_sweep_scope(row) != scope for row in checks):
        return False
    return any(_primary_session(row) and _sweep_scope(row) == scope for row in rows)


def _legacy_accepted(row: Mapping[str, object]) -> bool:
    """A negotiated session or observed suite overrides a conflicting rejection."""
    version = row.get("protocol_version")
    return (
        bool(version)
        and version != "TLSv1.3"
        and row.get("observation_type") in {"offered", "negotiated", "observed"}
    )


def _versions_rejected(checks: Sequence[Mapping[str, object]]) -> bool:
    """Require a distinct evidence ID for every version, regardless of replay order."""
    if not all(map(_confirmed_rejection, checks)):
        return False
    observations = {(_source_id(r), r.get("protocol_version")) for r in checks}
    return {version for _, version in observations} == _LEGACY_VERSIONS and len(
        {source for source, _ in observations}
    ) == len(observations)


def _tls13_only(rows: Sequence[Mapping[str, object]], asset: str) -> bool:
    """A helper cannot find a cipher for a protocol the primary runtime ruled out."""
    checks = []
    gaps = []
    for row in rows:
        if _legacy_accepted(row):
            return False
        if row.get("evidence_type") != "tls.legacy.protocol":
            continue
        if row.get("asset_id") != asset:
            return False
        if row.get("observation_type") == "not_testable":
            gaps.append(row)
        else:
            checks.append(row)
    if not _versions_rejected(checks):
        return False
    match gaps:
        case []:
            return True
        case [gap] if mode := _unsupported_helper(gap):
            return _primary_sweep(rows, checks, asset, mode)
    return False


def _incomplete_protocol(row: Mapping[str, object]) -> bool:
    """Separate a versioned positive or negative finding from a gap in coverage."""
    return row.get("evidence_type") == "tls.legacy.protocol" and (
        row.get("observation_type") not in {"offered", "not_offered"}
        or row.get("protocol_version") is None
        or row.get("failure_category") is not None
    )


def legacy_checks_complete(rows: Sequence[Mapping[str, object]]) -> bool:
    """Withhold sweep credit on incomplete probes unless TLS 1.3 exclusivity is proven."""
    if not any(map(_incomplete_protocol, rows)):
        return True
    assets = _session_assets(rows)
    return len(assets) == 1 and _tls13_only(rows, assets.pop())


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
