# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Check native QuScore claims even when every projection repeats the same error.

    Canonical evidence IDs -> factor citations -> eligibility of the published claim

Use the public weights and label registry without calling the scanner's accumulator,
winner selection or A+ decision. Cross-format equality alone misses #1450-1452.
"""

from __future__ import annotations

from typing import Any

from qureddy.core._quscore_tables import (
    CERT_PATTERNS,
    CERTIFICATE_POINTS,
    GROUP_EXACT,
    PQ_KEX_POINTS,
    compact_label,
)
from qureddy.core.certificate_score import signature_label

type _Row = dict[str, Any]
type _Index = dict[str, _Row]

_SSH_ROLES = {
    "Best exchange": ("pq_kex", "ssh.kex"),
    "Exchange floor": ("pq_kex", "ssh.kex"),
    "Host key": ("host_key", "ssh.hostkey"),
    "Cipher": ("cipher", "ssh.cipher"),
    "MAC": ("mac", "ssh.mac"),
}
_LEGACY = frozenset(("TLSv1", "TLSv1.1", "TLSv1.2"))
_OTHER_SIGNATURE_POINTS = 25


def _index(rows: list[_Row]) -> _Index:
    """Reject ambiguous citations rather than silently taking the last observation."""
    result: _Index = {}
    for row in rows:
        key = row.get("id")
        if not isinstance(key, str) or not key or key in result:
            raise ValueError("QuScore requires unique evidence and asset IDs")
        result[key] = row
    return result


def _ssh_offer(factor: _Row, row: _Row) -> str:
    """Bind a role to the actual offered algorithm, including zero-point weak offers."""
    role, _, algorithm = str(factor["factor"]).partition(" · ")
    category, kind = _SSH_ROLES.get(role, (None, None))
    if category != factor["category"]:
        raise ValueError("QuScore factor has the wrong SSH role")
    if (
        not row
        and category in ("cipher", "mac")
        and not factor["points"]
        and algorithm == "no classified offer"
    ):
        return role
    if (
        row.get("failure_category") is not None
        or row.get("observation_type") != "offered"
        or str(row.get("evidence_type")).removesuffix(".weak") != kind
        or not row.get("algorithm")
        or algorithm != row["algorithm"]
    ):
        raise ValueError("SSH QuScore factor lacks a matching offer")
    return role


def _citations(scanner: str, score: _Row, rows: _Index) -> None:
    """Email reports can have multiple scopes. Each citation must resolve in this scan."""
    roles = []
    for factor in score["factors"]:
        source = factor.get("source")
        if source is not None and (not isinstance(source, str) or source not in rows):
            raise ValueError("QuScore factor cites missing evidence")
        if scanner == "ssh":
            roles.append(_ssh_offer(factor, rows[source] if source else {}))
        elif scanner == "email" and not source:
            raise ValueError("Email QuScore factor requires an evidence source")
    if scanner == "ssh" and sorted(roles) != sorted(_SSH_ROLES):
        raise ValueError("SSH QuScore has missing or repeated offer roles")


def _issuer_label(signature: str) -> str:
    """Compare an OpenSSL issuer signature with its published weight label."""
    name = compact_label(signature)
    for token, label in CERT_PATTERNS:
        if token in name:
            return label
    if "ECDSA" in name:
        return "ECDSA-384" if "384" in name else "ECDSA-256"
    if "RSA" in name:
        bits = next((n for n in ("4096", "3072", "2048", "1024") if n in name), "2048")
        return f"RSA-{bits}"
    return signature


def _leaf(row: _Row) -> _Row | None:
    """Exclude handshake signatures, unavailable observations and chain issuers."""
    cert = row.get("certificate")
    if (
        row.get("evidence_type") != "tls.cert.signature"
        or row.get("observation_type") != "observed"
        or row.get("failure_category") is not None
        or not isinstance(cert, dict)
        or not cert.get("signature_algorithm")
    ):
        return None
    chain = cert.get("chain")
    role = cert.get("certificate_role")
    if chain is None:
        return cert if role == "leaf" else None
    index = chain.get("wire_index") if isinstance(chain, dict) else None
    return cert if type(index) is int and index == 0 and role in (None, "leaf") else None


def _certificate(score: _Row, rows: _Index) -> _Row:
    """Require the cited leaf and the reported issuer algorithm to agree (#1450)."""
    factors = [f for f in score["factors"] if f["category"] == "certificate"]
    leaves = {key: cert for key, row in rows.items() if (cert := _leaf(row))}
    signatures = {
        (c["signature_algorithm"], c.get("public_key_algorithm")) for c in leaves.values()
    }
    label = score.get("certificate_algorithm")
    if not label:
        if (
            len(signatures) == 1
            or score["certificate_points"]
            or any(
                f.get("source")
                or f["points"]
                or f["factor"] != "Leaf certificate signature unavailable"
                for f in factors
            )
        ):
            raise ValueError("QuScore certificate claim contradicts observed leaf evidence")
        return {}
    factor = factors[0] if len(factors) == 1 else {}
    leaf = leaves.get(factor.get("source") or "")
    if (
        len(signatures) != 1
        or not leaf
        or _issuer_label(leaf["signature_algorithm"]) != label
        or factor["factor"] != label
        or factor["points"] != score["certificate_points"]
        or factor["points"] != CERTIFICATE_POINTS.get(label, _OTHER_SIGNATURE_POINTS)
    ):
        raise ValueError("QuScore certificate credit requires a matching observed leaf")
    return leaf


def _exchanges(score: _Row, sessions: list[_Row]) -> None:
    """All negotiated groups enter inventory. Only a best supported offer earns credit (#1452)."""
    inventory = set()
    credits: dict[str, tuple[str, int]] = {}
    for row in sessions:
        offered = row["observation_type"] == "offered"
        raw = str(
            row.get("negotiated_group") or (row.get("expected_group") if offered else "") or ""
        ).strip()
        group = GROUP_EXACT.get(compact_label(raw), raw)
        if not offered and group:
            inventory.add(group)
        if group in PQ_KEX_POINTS:
            points = PQ_KEX_POINTS[group]
            credits[row["id"]] = (
                (f"{group} (offered)", points * 4 // 5) if offered else (group, points)
            )
    if score.get("pq_groups_accepted") != sorted(inventory):
        raise ValueError("QuScore KEX inventory disagrees with negotiated groups")
    best = max((value for _, value in credits.values()), default=0)
    factors = [f for f in score["factors"] if f["category"] == "pq_kex"]
    if score["pq_kex_points"] != best or len(factors) != int(bool(credits)):
        raise ValueError("QuScore KEX points or factor count lacks evidence")
    for factor in factors:
        if factor["points"] != best or credits.get(factor.get("source")) != (
            factor["factor"],
            best,
        ):
            raise ValueError("QuScore KEX winner disagrees with its source")


def _a_plus(leaf: _Row, rows: _Index, sessions: list[_Row]) -> None:
    """Check one coherent negotiation, its endpoint leaf and explicit legacy negatives (#1451)."""
    if any(
        compact_label(leaf.get(field)) != "MLDSA87"
        for field in ("public_key_algorithm", "signature_algorithm")
    ):
        raise ValueError("QuScore A+ requires ML-DSA-87 leaf key and issuer signature")
    if not any(
        row["observation_type"] == "negotiated"
        and row.get("evidence_type") == "tls.negotiation"
        and row.get("protocol_version") == "TLSv1.3"
        and row.get("cipher_suite") == "TLS_AES_256_GCM_SHA384"
        and compact_label(row.get("negotiated_group")) == "MLKEM1024"
        and compact_label(row.get("handshake_signature")) == "MLDSA87"
        for row in sessions
    ):
        raise ValueError("QuScore A+ requires one qualifying TLS negotiation")
    _legacy_sweep(rows)


def _legacy_sweep(rows: _Index) -> None:
    """Each older version needs a definite rejection with no contradictory observation."""
    rejected = set()
    for row in rows.values():
        version = row.get("protocol_version")
        if row.get("evidence_type") == "tls.legacy.protocol":
            if (
                row.get("observation_type") != "not_offered"
                or row.get("failure_category") is not None
            ):
                raise ValueError("QuScore A+ contradicts legacy protocol evidence")
            rejected.add(version)
        elif (
            version
            and version != "TLSv1.3"
            and row.get("observation_type") in ("offered", "negotiated")
        ):
            raise ValueError("QuScore A+ contradicts legacy protocol support")
    if _LEGACY - rejected:
        raise ValueError("QuScore A+ requires a complete legacy sweep")


def _offline_signature(rows: _Index) -> tuple[str | None, str | None]:
    """Only a single complete observation can identify the scored issuer (#1448)."""
    if not rows or any(
        row.get("evidence_type") not in ("tls.cert.signature", "cert.file")
        or row.get("observation_type") in ("offered", "negotiated")
        for row in rows.values()
    ):
        raise ValueError("Certificate assessment requires certificate-only evidence")
    if len(rows) != 1:
        return None, None
    (row,) = rows.values()
    if (
        row["evidence_type"] != "tls.cert.signature"
        or row.get("observation_type") != "observed"
        or row.get("failure_category") is not None
        or (cert := row.get("certificate")) is None
    ):
        return None, None
    signature = cert["signature_algorithm"]
    if not isinstance(signature, str) or row.get("algorithm") != signature:
        raise ValueError("Certificate issuer signature conflicts with evidence")
    bits = cert.get("public_key_bits") if cert.get("is_self_signed") is True else None
    if bits is not None and (type(bits) is not int or bits <= 0):
        raise ValueError("Invalid certificate signer size")
    return signature, signature_label(signature, bits)


def _certificate_only(score: _Row, rows: _Index) -> None:
    """An observed zero requires a source just as positive points do."""
    algorithm, label = _offline_signature(rows)
    points = CERTIFICATE_POINTS[label] if label is not None else None
    if (score["certificate_algorithm"], score["certificate_points"]) != (algorithm, points):
        raise ValueError("Certificate points or algorithm disagree with issuer evidence")
    expected = []
    if points is not None:
        (source,) = rows
        expected.append(
            {"category": "certificate", "factor": label, "points": points, "source": source}
        )
    if score["factors"] != expected:
        raise ValueError("Certificate factor must cite the measured issuer signature")


def _tls(score: _Row, rows: _Index) -> None:
    """Only endpoint observations can support a negotiation or protocol grade."""
    sessions = [
        row
        for row in rows.values()
        if row.get("failure_category") is None
        and row.get("evidence_type")
        in ("tls.negotiation", "tls.legacy.cipher", "tls.legacy.protocol")
        and row.get("observation_type") in ("negotiated", "offered")
    ]
    if not any(row.get("protocol_version") and row.get("cipher_suite") for row in sessions):
        raise ValueError("TLS QuScore lacks a measured suite")
    leaf = _certificate(score, rows)
    _exchanges(score, sessions)
    if score["rating"] == "A+":
        _a_plus(leaf, rows, sessions)


def _validate(canonical: _Row) -> None:
    """Scope the citations to one scanned asset for every endpoint grade."""
    summary = canonical["summary"]
    score = summary.get("quscore")
    if score is None:
        return
    scanner = canonical["scan"]["scanner_name"]
    rows = _index(canonical["evidence"])
    assets = _index(canonical["assets"])
    if scanner in ("tls", "cert", "ssh") and (
        len(assets) != 1
        or any(asset.get("protocol") != scanner for asset in assets.values())
        or any(
            row.get("protocol") != scanner or row.get("asset_id") not in assets
            for row in rows.values()
        )
    ):
        raise ValueError("QuScore evidence must belong to the scanned endpoint")
    _citations(scanner, score, rows)
    if scanner == "tls":
        _tls(score, rows)
    elif scanner == "cert":
        _certificate_only(score, rows)
    elif scanner == "email":
        if policy := summary.get("policy_score"):
            _citations(scanner, policy, rows)
        for delivery in summary.get("delivery_scores", {}).values():
            _citations(scanner, delivery, rows)


def validate_score_attribution(canonical: dict[str, Any]) -> None:
    """Reject a grade attributed to missing, unrelated or incompatible observations."""
    try:
        _validate(canonical)
    except (AttributeError, KeyError, TypeError) as exc:
        raise ValueError("scan.json: malformed QuScore attribution or evidence") from exc
    except ValueError as exc:
        raise ValueError(f"scan.json: {exc}") from exc
