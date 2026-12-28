# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Check native QuScore claims even when every projection repeats the same error.

    Canonical evidence IDs -> factor citations -> eligibility of the published claim

Check endpoint eligibility without calling the scanner's winner selection or A+ decision.
For offline files, bind the certificate assessment to the public facts and scan time.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from scripts.bundle_json import same_json

from qureddy.core._quscore_certificate import signature_label
from qureddy.core._quscore_evidence import legacy_checks_complete
from qureddy.core._quscore_tables import (
    CERTIFICATE_POINTS,
    GROUP_EXACT,
    PQ_KEX_POINTS,
    compact_label,
)
from qureddy.core.certificate import CertificateDetails
from qureddy.core.certificate_score import assess_certificate
from qureddy.core.dns import DNSObservation
from qureddy.core.dns_score import assess_dns
from qureddy.core.target_models import DNSDomainTarget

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


def _issuer_label(leaf: _Row, rows: _Index) -> str | None:
    """Use only captured certificates for issuer verification on this endpoint."""
    issuers = [
        cert["pem"]
        for row in rows.values()
        if row.get("observation_type") == "observed"
        and row.get("evidence_type") == "tls.cert.signature"
        and row.get("failure_category") is None
        and isinstance(cert := row.get("certificate"), dict)
        and isinstance(cert.get("pem"), str)
    ]
    return signature_label(leaf["signature_algorithm"], leaf, issuers)


def _leaf(row: _Row) -> _Row | None:
    """Exclude handshake signatures, unavailable observations and chain issuers."""
    cert = row.get("certificate")
    if (
        row.get("evidence_type") != "tls.cert.signature"
        or row.get("observation_type") != "observed"
        or row.get("failure_category") is not None
        or not isinstance(cert, dict)
        or cert.get("is_ca") is True
        or cert.get("signature_algorithm") in (None, "", "UNKNOWN")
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
        or _issuer_label(leaf, rows) != label
        or factor["factor"] != label
        or factor["points"] != score["certificate_points"]
        or factor["points"] != CERTIFICATE_POINTS.get(label, 0)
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
    if not legacy_checks_complete(list(rows.values())):
        raise ValueError("QuScore A+ contradicts legacy protocol evidence")
    rejected = set()
    for row in rows.values():
        version = row.get("protocol_version")
        if row.get("evidence_type") == "tls.legacy.protocol":
            if row.get("observation_type") == "not_testable":
                continue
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


def _offline_certificate(rows: _Index) -> tuple[CertificateDetails | None, str]:
    """A directory or failed observation cannot supply one certificate's facts."""
    if any(
        row.get("evidence_type") not in ("tls.cert.signature", "cert.file")
        or row.get("observation_type") in ("offered", "negotiated")
        for row in rows.values()
    ):
        raise ValueError("Certificate assessment requires certificate-only evidence")
    if len(rows) != 1:
        return None, ""
    (row,) = rows.values()
    if (
        row["evidence_type"] != "tls.cert.signature"
        or row.get("observation_type") != "observed"
        or row.get("failure_category") is not None
        or (details := row.get("certificate")) is None
    ):
        return None, ""
    try:
        cert = CertificateDetails.model_validate(details)
    except ValueError as exc:
        raise ValueError("Invalid certificate observation") from exc
    if not same_json(cert.model_dump(mode="json"), details):
        raise ValueError("Certificate observation contains noncanonical fields or types")
    if cert.public_key_bits is not None and cert.public_key_bits <= 0:
        raise ValueError("Invalid certificate key size")
    if row.get("algorithm") != cert.signature_algorithm:
        raise ValueError("Certificate issuer signature conflicts with evidence")
    return cert, row["id"]


def _certificate_only(summary: _Row, rows: _Index, started_at: str) -> None:
    """Check attribution and validity at scan time, even when every export agrees."""
    at = datetime.fromisoformat(started_at)
    if at.tzinfo is None:
        raise ValueError("Certificate assessment needs a timezone-aware scan time")
    cert, source = _offline_certificate(rows)
    score = summary["quscore"]
    if any(not source or factor.get("source") != source for factor in score["factors"]):
        raise ValueError("Certificate factors must cite the single observed certificate")
    expected = assess_certificate(cert, source, at)
    if not same_json(score, expected.model_dump(mode="json")):
        raise ValueError("Certificate assessment disagrees with observed evidence or scan time")
    if summary["quscore_reason"] != expected.reason:
        raise ValueError("Certificate explanation disagrees with assessment")


def _dns_observations(rows: _Index) -> dict[str, DNSObservation]:
    """Keep the typed question, source and observation aligned with their evidence ID."""
    observations = {}
    for ref, row in rows.items():
        dns = DNSObservation.model_validate(row["dns"])
        if not same_json(dns.model_dump(mode="json"), row["dns"]):
            raise ValueError("DNS observation contains noncanonical fields or types")
        if (
            row.get("evidence_type") != f"dns.{dns.rrtype.lower()}"
            or row.get("source") != dns.source
            or row.get("observation_type") != "observed"
        ):
            raise ValueError("DNS assessment requires matching DNS questions")
        observations[ref] = dns
    return observations


def _dns(canonical: _Row, rows: _Index) -> None:
    """Replay DNS decisions from redacted observations, keeping imports untrusted."""
    target = DNSDomainTarget.model_validate(canonical["target"])
    summary = canonical["summary"]
    if target.locator != summary["target"] or target.locator != canonical["assets"][0]["locator"]:
        raise ValueError("DNS assessment must describe the scanned domain")
    collectors = [item["collector"] for item in canonical["coverage"]]
    sources = [collector for collector in collectors if collector in ("DNS", "import")]
    if len(sources) != 1 or not rows:
        raise ValueError("DNS assessment requires one collector and its observations")
    expected = assess_dns(target.host, _dns_observations(rows), live=sources[0] == "DNS")
    if not same_json(summary["quscore"], expected.model_dump(mode="json")):
        raise ValueError("DNS assessment disagrees with observed evidence")
    if summary.get("quscore_reason") != expected.reason:
        raise ValueError("DNS explanation disagrees with assessment")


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
    if scanner in ("tls", "cert", "dns", "ssh") and (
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
        _certificate_only(summary, rows, canonical["scan"]["started_at"])
    elif scanner == "dns":
        _dns(canonical, rows)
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
