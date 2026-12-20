# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Check whether the recorded observations support claims made by the bundle."""

from __future__ import annotations

from typing import Any

from qureddy.core._quscore_tables import GROUP_EXACT, GROUP_PATTERNS, PQ_KEX_POINTS
from qureddy.core.pqc import is_pq_kem
from qureddy.core.quscore import RATING_A_PLUS_MIN
from qureddy.core.signatures import classify_pqc_signature
from qureddy.scanners.tls.legacy_probe import LEGACY_PROTOCOLS

type Row = dict[str, Any]
_GROUPS = dict(GROUP_PATTERNS)
_LOWER = {version for _, version in LEGACY_PROTOCOLS}
_NEGATIVE = "tls.legacy.protocol_not_offered"


def _group(name: object) -> str:
    """Match the whole group so a hybrid cannot satisfy a pure KEM claim."""
    label = str(name).strip().lower()
    token = label.replace("-", "").replace("_", "")
    return _GROUPS.get(token, GROUP_EXACT.get(label, label))


def _group_errors(score: Row, negotiated: list[Row]) -> list[str]:
    groups = {_group(row.get("negotiated_group")) for row in negotiated}
    accepted = {_group(name) for name in score.get("pq_groups_accepted") or []}
    missing = sorted(name for name in groups - accepted if is_pq_kem(name))
    errors = [f"pq_groups_accepted missing {name!r}" for name in missing]
    if accepted - groups:
        errors.append("pq_groups_accepted contains an unconfirmed group")
    factors = [item for item in score["factors"] if item["category"] == "pq_kex"]
    if score["pq_kex_points"] and len(factors) != 1:
        errors.append("pq_kex_points require a single winning factor")
    for factor in factors:
        name, points = _group(factor["factor"]), factor["points"]
        if (
            name not in groups
            or PQ_KEX_POINTS.get(name) != points
            or points != score["pq_kex_points"]
        ):
            errors.append(f"pq_kex factor {name!r} lacks evidence for {points} points")
    return errors


def _observed_leaf(row: Row) -> bool:
    cert = row.get("certificate")
    return (
        row.get("evidence_type") == "tls.cert.signature"
        and row.get("observation_type") == "observed"
        and isinstance(cert, dict)
        and bool(cert.get("signature_algorithm"))
        and cert.get("certificate_role") in (None, "leaf")
        and (cert.get("chain") or {}).get("wire_index", 0) == 0
    )


def _ml_dsa_87(value: object) -> bool:
    signature = classify_pqc_signature(str(value))
    return signature is not None and signature[0] == "ML-DSA-87"


def _supports_a_plus(handshake: Row, leaves: list[Row], rows: list[Row]) -> bool:
    """A shared asset is necessary. Separate probes cannot prove session identity."""
    asset = handshake.get("asset_id")
    if not (
        asset
        and handshake.get("protocol_version") == "TLSv1.3"
        and _group(handshake.get("negotiated_group")) == "ML-KEM-1024"
        and handshake.get("cipher_suite") == "TLS_AES_256_GCM_SHA384"
        and _ml_dsa_87(handshake.get("handshake_signature"))
    ):
        return False
    if not any(
        row.get("asset_id") == asset
        and _ml_dsa_87(row["certificate"].get("public_key_algorithm"))
        and _ml_dsa_87(row["certificate"]["signature_algorithm"])
        for row in leaves
    ):
        return False
    excluded = set()
    for row in rows:
        if row.get("asset_id") != asset:
            continue
        version = row.get("protocol_version")
        state = row.get("observation_type")
        if version in _LOWER and state in ("offered", "negotiated"):
            return False
        if row.get("evidence_type") == "tls.legacy.protocol" and state == "not_offered":
            excluded.add(version)
    return excluded >= _LOWER


def _negative_errors(findings: list[Row], rows: list[Row]) -> list[str]:
    """A completed sweep by a different runtime cannot validate a timed-out probe."""
    negatives = {
        row.get("id"): row
        for row in rows
        if row.get("evidence_type") == "tls.legacy.protocol"
        and row.get("observation_type") == "not_offered"
    }
    errors = []
    for index, finding in enumerate(findings):
        if finding.get("rule_id") != _NEGATIVE:
            continue
        refs = finding.get("evidence_ids") or []
        if not any(
            ref in negatives
            and all(
                negatives[ref].get(field) == finding.get(field)
                for field in ("asset_id", "protocol_version", "runtime")
            )
            for ref in refs
        ):
            errors.append(f"findings[{index}] {_NEGATIVE} lacks matching not_offered evidence")
    return errors


def evidence_errors(canonical: dict[str, Any]) -> list[str]:
    """Check a schema-validated scan without recomputing the endpoint score."""
    rows = canonical.get("evidence") or []
    errors = _negative_errors(canonical.get("findings", []), rows)
    score = canonical["summary"].get("quscore")
    if not isinstance(score, dict):
        return errors
    scanner = canonical["scan"]["scanner_name"]
    if scanner != "tls":
        return [*errors, f"TLS QuScore does not apply to {scanner!r} scans"]
    negotiated = [
        row
        for row in rows
        if row.get("evidence_type") == "tls.negotiation"
        and row.get("observation_type") == "negotiated"
    ]
    errors.extend(_group_errors(score, negotiated))
    leaves = [row for row in rows if _observed_leaf(row)]
    if score.get("certificate_points") and not any(
        leaf.get("asset_id") == row.get("asset_id") for leaf in leaves for row in negotiated
    ):
        errors.append("certificate_points require an observed leaf for the endpoint")
    if score.get("score", 0) >= RATING_A_PLUS_MIN and not any(
        _supports_a_plus(row, leaves, rows) for row in negotiated
    ):
        errors.append(
            "A+ lacks a qualifying TLS 1.3 negotiation, same-asset leaf or protocol coverage"
        )
    return errors
