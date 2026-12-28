# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Check native QuScore claims even when every projection repeats the same error.

    Canonical evidence IDs -> factor citations -> eligibility of the published claim

Validate the cited TLS path independently of scanner selection and grade decisions.
For offline files, bind the certificate assessment to the public facts and scan time.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from scripts.bundle_json import same_json

from qureddy.core._quscore_evidence import issuer_points
from qureddy.core._quscore_tables import CERTIFICATE_POINTS, compact_label
from qureddy.core.certificate import CertificateDetails
from qureddy.core.certificate_score import assess_certificate
from qureddy.core.dns import DNSObservation
from qureddy.core.dns_score import assess_dns
from qureddy.core.quscore_factors import parameter_factors
from qureddy.core.signatures import classify_pqc_signature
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


def _leaf(row: _Row) -> _Row | None:
    """Exclude handshake signatures, unavailable observations and chain issuers."""
    cert = row.get("certificate")
    if (
        row.get("evidence_type") != "tls.cert.signature"
        or row.get("observation_type") != "observed"
        or row.get("failure_category") is not None
        or not isinstance(cert, dict)
        or cert.get("is_ca")
        or cert.get("usage_readable") is False
        or cert.get("certificate_role") != "leaf"
        or cert.get("input_kind")
        or not cert.get("signature_algorithm")
    ):
        return None
    chain = cert.get("chain")
    if chain is None:
        return cert
    index = chain.get("wire_index") if isinstance(chain, dict) else None
    return cert if type(index) is int and index == 0 else None


def _certificate(score: _Row, rows: _Index) -> _Row:
    """Require a citation to an unambiguous endpoint leaf, independently of transport."""
    factors = [f for f in score["factors"] if f["category"] == "certificate"]
    leaves = {key: cert for key, row in rows.items() if (cert := _leaf(row))}
    algorithm = score.get("certificate_algorithm")
    first = next(iter(leaves.values()), None)
    if not first or any(cert != first for cert in leaves.values()):
        if factors or algorithm or score["rating"] is not None:
            raise ValueError("QuScore certificate credit requires one observed endpoint leaf")
        return {}
    factor = factors[0] if len(factors) == 1 else {}
    leaf = leaves.get(factor.get("source") or "")
    if not leaf or algorithm != leaf["signature_algorithm"]:
        raise ValueError("QuScore certificate source disagrees with the endpoint leaf")
    # Check the registry key independently so a casing mismatch cannot pass as zero.
    if pq := classify_pqc_signature(algorithm):
        if factor["points"] != CERTIFICATE_POINTS.get(pq[0].upper()):
            raise ValueError("QuScore signature credit disagrees with its registered parameter set")
    elif factor["points"] != issuer_points(CertificateDetails.model_validate(leaf)):
        raise ValueError("QuScore certificate weight differs from the observed issuer")
    return leaf


def _a_plus(leaf: _Row, rows: _Index, row: _Row) -> None:
    """Check one coherent negotiation, its endpoint leaf and explicit legacy negatives (#1451)."""
    if any(
        compact_label(leaf.get(field)) != "MLDSA87"
        for field in ("public_key_algorithm", "signature_algorithm")
    ):
        raise ValueError("QuScore A+ requires ML-DSA-87 leaf key and issuer signature")
    if not (
        row["observation_type"] == "negotiated"
        and row.get("evidence_type") == "tls.negotiation"
        and row.get("protocol_version") == "TLSv1.3"
        and row.get("cipher_suite") == "TLS_AES_256_GCM_SHA384"
        and compact_label(row.get("negotiated_group")) == "MLKEM1024"
        and compact_label(row.get("handshake_signature")) == "MLDSA87"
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
    """Transport points must all be earned by a single successful observation."""
    transport = [f for f in score["factors"] if f["category"] != "certificate"]
    sources = {f.get("source") for f in transport}
    if len(sources) != 1 or None in sources:
        raise ValueError("TLS transport factors require one source")
    session = rows[sources.pop()]
    if session.get("failure_category") or not session.get("cipher_suite"):
        raise ValueError("TLS QuScore lacks a measured suite")
    offered = score["scope"] == "tls_offer"
    expected = ("tls.legacy.cipher", "offered") if offered else ("tls.negotiation", "negotiated")
    if (session["evidence_type"], session["observation_type"]) != expected:
        raise ValueError("TLS scope disagrees with the cited observation")
    if not offered and (score["scope"] == "session") != (
        session.get("probe_role") == "hybrid_readiness"
    ):
        raise ValueError("TLS primary and alternate probes cannot be interchanged")
    weights = parameter_factors(
        session["id"],
        session.get("protocol_version"),
        session["cipher_suite"],
        None if offered else session.get("negotiated_group"),
        offered=offered,
    )
    if not same_json(transport, [f.model_dump(mode="json") for f in weights]):
        raise ValueError("TLS transport points differ from the cited path")
    leaf = _certificate(score, rows)
    if score["rating"] == "A+":
        _a_plus(leaf, rows, session)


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
