# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Canonical scan and asset identity helpers.

    ReportTarget ──▶ canonical identity ──▶ stable asset digest
         │                    └─────────▶ readable bounded slug
         └────────────────────▶ run hint + high-entropy scan ID
    Observations + conclusions → canonical inventory → assessment → scan context

Asset identity excludes execution state. Scan identity includes execution time
and a cryptographically random suffix. Evidence and finding identities use the
same canonical boundary.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from qureddy.core.asset_identity import WALLET_SCHEMES, asset_identity_hash
from qureddy.core.asset_identity import (
    canonical_asset_identity as canonical_asset_identity,  # noqa: PLC0414 -- public identity API
)
from qureddy.core.crypto_metadata import finding_observation_type, resolve_crypto_metadata
from qureddy.core.email import DNS_DKIM_SOURCE, OFFLINE_DKIM_SOURCE, DKIMSignature
from qureddy.core.ike import ikev2_named_transform, ikev2_transform_oid
from qureddy.core.models import Evidence, Finding
from qureddy.core.protocol_identifiers import (
    asset_protocol_identifiers,
    evidence_protocol_identifiers,
    finding_protocol_identifiers,
)
from qureddy.core.rules import guidance_fields
from qureddy.core.signature_exposure import (
    assess_signatures,
    explain_signatures,
    with_signature_risk,
)
from qureddy.core.tls_cipher_suites import cipher_suite_identity

if TYPE_CHECKING:
    from collections.abc import Sequence

    from qureddy.core.models import Asset, ObservationType, ReportTarget, ScanResult, ScanSummary

_ASSET_DIGEST_HEX_LEN = 20
_LEGACY_ID_HEX_LEN = 12
_SLUG_MAX_LENGTH = 48


def _slug(value: str) -> str:
    """Return a bounded, lowercase operator hint suitable for an identifier."""
    normalized = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")
    return (normalized or "target")[:_SLUG_MAX_LENGTH].rstrip("-")


def asset_id(target: ReportTarget, *, protocol: str | None = None, scope: str | None = None) -> str:
    """Return a stable, readable QuReddy asset ID for a logical target."""
    digest = asset_identity_hash(target, protocol=protocol, scope=scope)[:_ASSET_DIGEST_HEX_LEN]
    subject_hint = target.subject or target.host
    hint = (
        f"{target.scheme}-{subject_hint}"
        if target.port is None or (protocol or target.scheme) in WALLET_SCHEMES
        else f"{target.scheme}-{subject_hint}-{target.port}"
    )
    return f"qr-asset-{_slug(hint)}-{digest}"


def _value(value: object) -> object:
    """Convert an enum-like value to its stable serialized representation."""
    return getattr(value, "value", value)


def _digest(payload: dict[str, object]) -> str:
    """Hash one sorted, compact identity payload."""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _shared_identity_fields(
    record: Evidence | Finding, primary: Evidence | None = None
) -> dict[str, object]:
    """Keep the same protocol and algorithm fields, including nulls, in both v1 hashes."""
    fields: dict[str, object] = {
        "asset_id": record.asset_id,
        "runtime": record.runtime,
        "protocol": record.protocol,
        "protocol_version": record.protocol_version,
        "algorithm": record.algorithm,
        "primitive": record.primitive,
        "oid": record.oid,
        "parameter_set_identifier": record.parameter_set_identifier,
        "nist_quantum_security_level": record.nist_quantum_security_level,
        "classical_security_level": record.classical_security_level,
        "classification_status": _value(record.classification_status),
        "negotiated_group": record.negotiated_group,
        "ike_exchange_mode": _value(record.ike_exchange_mode),
        "transport": _value(record.transport),
        "probe_state": _value(record.probe_state),
        "probe_identity": record.probe_identity,
        "protocol_identifiers": tuple(
            identifier.model_dump(mode="json") for identifier in record.protocol_identifiers
        ),
    }
    # Distinguish certificates on one asset without hashing PEM wrapping or evidence IDs.
    source = record if isinstance(record, Evidence) else primary
    if source and source.certificate and (fingerprint := source.certificate.sha256_fingerprint):
        fields["certificate_sha256"] = fingerprint
    return fields


def evidence_identity_hash(evidence: Evidence) -> str:
    """Return the full hash for one canonical evidence fact."""
    payload = {
        "version": "qureddy.evidence.v1",
        **_shared_identity_fields(evidence),
        "source": evidence.source,
        "evidence_type": evidence.evidence_type,
        "observation_type": _value(evidence.observation_type),
        "cipher_suite": evidence.cipher_suite,
        "attempt_number": evidence.attempt_number,
        "return_code": evidence.return_code,
        "handshake_signature": evidence.handshake_signature,
        "handshake_hash": evidence.handshake_hash,
        "key_bits": evidence.key_bits,
        "probe_role": _value(evidence.probe_role),
        "expected_group": evidence.expected_group,
        "ike_group_id": evidence.ike_group_id,
        "failure_category": _value(evidence.failure_category),
        "public_key": evidence.public_key,
        "public_key_format": evidence.public_key_format,
        "notes": evidence.notes,
    }
    if evidence.ike_notify_code is not None:
        payload["ike_notify_code"] = evidence.ike_notify_code
    if evidence.tls_reference_name is not None:
        payload.update(
            tls_reference_name=evidence.tls_reference_name,
            tls_name_matches=evidence.tls_name_matches,
            tls_chain_error=evidence.tls_chain_error,
        )
    if evidence.dns is not None:
        payload["dns"] = evidence.dns.model_dump(mode="json")
    if evidence.email is not None:
        mail = evidence.email.model_dump(mode="json")
        # Local replay time is provenance. Preserve any change to expiry at verification.
        if evidence.source in {OFFLINE_DKIM_SOURCE, DNS_DKIM_SOURCE} and isinstance(
            evidence.email, DKIMSignature
        ):
            mail.pop("verified_at", None)
            mail["expiry"] = evidence.email.expiry
        payload["email"] = mail
    return _digest(payload)


def finding_identity_hash(finding: Finding, *, primary: Evidence | None = None) -> str:
    """Hash the conclusion and its primary certificate, excluding evidence links."""
    payload = {
        "version": "qureddy.finding.v1",
        **_shared_identity_fields(finding, primary),
        "rule_id": finding.rule_id,
        "finding_type": finding.finding_type,
        "key_size": finding.key_size,
        "ike_exchange_modes": tuple(_value(value) for value in finding.ike_exchange_modes),
        "severity": _value(finding.severity),
        "readiness": _value(finding.readiness),
        "confidence": _value(finding.confidence),
        "cwe_ids": finding.cwe_ids,
    }
    # Separate saved verdicts on one key (#1591). Message, times and reason text
    # stay out of the identity so repeat deliveries do not split a finding.
    if finding.dkim is not None:
        payload["dkim"] = finding.dkim.model_dump(mode="json", exclude={"reasons"})
    if finding.dmarc_request is not None:
        payload["dmarc_request"] = finding.dmarc_request
    if finding.dmarc_alternatives is not None:
        payload["dmarc_alternatives"] = finding.dmarc_alternatives
    # The peer verdict can change independently of the negotiated TLS parameters.
    if finding.certificate_validation is not None:
        payload["certificate_validation"] = finding.certificate_validation
    if finding.postmaster is not None:
        # Hash structured outcomes, never row order, prose, dates or rates (#1624).
        payload["postmaster"] = finding.postmaster.model_dump(mode="json")
    return _digest(payload)


def require_finding_hash(finding: Finding) -> str:
    """Return the canonical hash already attached to a Finding."""
    if finding.finding_hash is None:
        raise ValueError(f"finding {finding.id!r} is not canonicalized")
    return finding.finding_hash


def _asset_fingerprint(asset: Asset) -> str:
    """Return the stable visible asset fingerprint used in child IDs."""
    if asset.identity_hash:
        return asset.identity_hash[:_ASSET_DIGEST_HEX_LEN]
    return asset.id.rsplit("-", 1)[-1]


def canonicalize_scan_result(result: ScanResult) -> ScanResult:
    """Assign stable evidence/finding identities and repair their references."""
    assets, evidence, findings, updates = canonicalize_inventory(
        result.target, result.assets, result.evidence, result.findings
    )
    return apply_scan_context(
        result.model_copy(
            update={
                "assets": assets,
                "evidence": tuple(evidence),
                "findings": tuple(findings),
                "summary": _resolve_summary_refs(result.summary, updates),
            }
        )
    )


def canonicalize_inventory(
    target: ReportTarget,
    assets: tuple[Asset, ...],
    observations: Sequence[Evidence],
    conclusions: Sequence[Finding],
) -> tuple[tuple[Asset, ...], list[Evidence], list[Finding], dict[str, str]]:
    """Resolve identities before assessment. Existing summaries also need the ID map."""
    assets = tuple(_canonical_asset(asset, target) for asset in assets)
    asset_by_id = {asset.id: asset for asset in assets}
    evidence_updates: dict[str, str] = {}
    evidence: list[Evidence] = []
    evidence_ids: set[str] = set()
    for item in observations:
        old_id, canonical = _canonical_evidence(item, target, asset_by_id, evidence_ids)
        if old_id in evidence_updates:
            raise ValueError("duplicate temporary evidence identifier")
        evidence_updates[old_id] = canonical.id
        evidence.append(canonical)
    finding_ids: set[str] = set()
    evidence_by_id = {item.id: item for item in evidence}
    findings = [
        _canonical_finding(item, asset_by_id, evidence_by_id, evidence_updates, finding_ids)
        for item in conclusions
    ]
    return assets, evidence, findings, evidence_updates


def apply_scan_context(result: ScanResult) -> ScanResult:
    """Attach transport and signature explanations to a report with stable references."""
    transport = result.target.transport_fields()
    exposures = assess_signatures(result.evidence)
    return result.model_copy(
        update={
            "scan": result.scan.model_copy(update=transport),
            "findings": explain_signatures(list(result.findings), exposures),
            "summary": with_signature_risk(result.summary.model_copy(update=transport), exposures),
        }
    )


def _resolve_summary_refs(summary: ScanSummary, updates: dict[str, str]) -> ScanSummary:
    """Resolve interpretation references while preserving non-evidence score sources."""
    if (interpretation := summary.interpretation) is not None:
        refs = _resolve_evidence_refs("summary", interpretation.evidence_refs, updates)
        summary = summary.model_copy(
            update={"interpretation": interpretation.model_copy(update={"evidence_refs": refs})}
        )
    if (score := summary.quscore) is not None:
        factors = type(score.factors)(
            factor.model_copy(update={"source": updates[factor.source]})
            if factor.source in updates
            else factor
            for factor in score.factors
        )
        summary = summary.model_copy(
            update={"quscore": score.model_copy(update={"factors": factors})}
        )
    return summary


def _resolve_evidence_refs(
    source: str, refs: tuple[str, ...], updates: dict[str, str]
) -> tuple[str, ...]:
    """Keep each consumer's ordered selection when replacing temporary evidence IDs."""
    missing = sorted(set(refs).difference(updates))
    if missing:
        raise ValueError(f"{source} references unknown evidence: {', '.join(missing)}")
    return tuple(updates[ref] for ref in refs)


def _canonical_asset(asset: Asset, target: ReportTarget) -> Asset:
    """Validate or assign the full identity hash for one asset."""
    # A batch may contain multiple deliveries of the same message on distinct routes.
    scope = asset.locator if asset.asset_type == "email.delivery" else None
    identity_hash = asset_identity_hash(target, protocol=asset.protocol, scope=scope)
    if asset.identity_hash and asset.identity_hash != identity_hash:
        raise ValueError(f"asset {asset.id!r} has a conflicting identity_hash")
    return asset.model_copy(
        update={
            "identity_hash": identity_hash,
            "protocol_identifiers": asset_protocol_identifiers(asset, target),
        }
    )


def _canonical_evidence(
    item: Evidence, target: ReportTarget, assets: dict[str, Asset], seen_ids: set[str]
) -> tuple[str, Evidence]:
    """Assign one evidence identity and reject collisions or conflicts."""
    item = item.model_copy(
        update=_metadata_update(item, item.observation_type)
        | {"protocol_identifiers": evidence_protocol_identifiers(item, target)}
    )
    identity_hash = evidence_identity_hash(item)
    if item.identity_hash and item.identity_hash != identity_hash:
        raise ValueError(f"evidence {item.id!r} has a conflicting identity_hash")
    asset = assets.get(item.asset_id)
    fingerprint = _asset_fingerprint(asset) if asset else item.asset_id
    semantic = _slug(
        "-".join(
            value
            for value in (
                item.evidence_type,
                str(_value(item.observation_type)),
                item.probe_role.value if item.probe_role else None,
                item.algorithm or item.cipher_suite or item.negotiated_group,
            )
            if value
        )
    )
    stable_id = f"qr-ev-{fingerprint}-{semantic}-{identity_hash[:_ASSET_DIGEST_HEX_LEN]}"
    stable_id = _unique_identity_id(stable_id, seen_ids)
    return item.id, item.model_copy(update={"id": stable_id, "identity_hash": identity_hash})


def _canonical_finding(
    item: Finding,
    assets: dict[str, Asset],
    evidence: dict[str, Evidence],
    evidence_updates: dict[str, str],
    seen_ids: set[str],
) -> Finding:
    """Assign one finding identity and rewrite its evidence references."""
    resolved_evidence_ids = _resolve_evidence_refs(
        f"finding {item.id!r}", item.evidence_ids, evidence_updates
    )
    item = item.model_copy(update={"evidence_ids": resolved_evidence_ids})
    asset = assets.get(item.asset_id)
    item = item.model_copy(
        update=_metadata_update(item, finding_observation_type(item, evidence))
        | guidance_fields(item, asset_protocol=asset.protocol if asset else item.protocol)
        | {"protocol_identifiers": finding_protocol_identifiers(item, evidence)}
    )
    identity_hash = finding_identity_hash(item, primary=item.primary_evidence(evidence))
    if item.finding_hash and item.finding_hash != identity_hash:
        raise ValueError(f"finding {item.id!r} has a conflicting finding_hash")
    fingerprint = _asset_fingerprint(asset) if asset else item.asset_id
    semantic = _slug(
        "-".join(
            filter(None, (item.protocol, item.rule_id, item.algorithm or item.negotiated_group))
        )
    )
    stable_id = f"qr-finding-{fingerprint}-{semantic}-{identity_hash[:_ASSET_DIGEST_HEX_LEN]}"
    stable_id = _unique_identity_id(stable_id, seen_ids)
    return item.model_copy(update={"id": stable_id, "finding_hash": identity_hash})


def _record_suite(record: Evidence | Finding) -> str | None:
    """Findings carry the selected TLS suite in their algorithm field."""
    if isinstance(record, Evidence):
        return record.cipher_suite
    if record.protocol == "tls" and record.algorithm and cipher_suite_identity(record.algorithm)[1]:
        return record.algorithm
    return None


def _metadata_update(
    record: Evidence | Finding, observation_type: ObservationType
) -> dict[str, object]:
    """Resolve shared crypto metadata before identity hashing and projection."""
    oid = record.oid
    if oid is None and isinstance(record, Evidence) and record.protocol == "ike":
        oid = ikev2_transform_oid(ikev2_named_transform(record))
    metadata = resolve_crypto_metadata(
        observation_type=observation_type,
        algorithm=record.algorithm,
        negotiated_group=record.negotiated_group,
        cipher_suite=_record_suite(record),
        oid=oid,
        nist_quantum_security_level=record.nist_quantum_security_level,
        classical_security_level=record.classical_security_level,
        key_bits=(record.key_bits if isinstance(record, Evidence) else record.key_size),
    )
    return {
        "oid": metadata.oid,
        "nist_quantum_security_level": metadata.nist_quantum_security_level,
        "classical_security_level": metadata.classical_security_level,
        "classification_status": metadata.classification_status,
    }


def _unique_identity_id(base_id: str, seen_ids: set[str]) -> str:
    """Keep duplicate identical observations distinct without merging them."""
    candidate = base_id
    duplicate_number = 2
    while candidate in seen_ids:
        candidate = f"{base_id}-dup-{duplicate_number:02d}"
        duplicate_number += 1
    seen_ids.add(candidate)
    return candidate


def scan_id(target: ReportTarget, *, scanner_name: str) -> str:
    """Return a run-unique ID with a bounded target hint and UTC timestamp."""
    timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    port = f"-{target.port}" if target.port is not None else ""
    hint = _slug(f"{scanner_name}-{target.subject or target.host}{port}")
    return f"qr-scan-{hint}-{timestamp}-{secrets.token_hex(10)}"


def new_id(prefix: str) -> str:
    """Return a legacy unique short ID for records not yet migrated (#1331).

    New asset and scan producers use :func:`asset_id` and :func:`scan_id`.
    """
    return f"{prefix}-{uuid.uuid4().hex[:_LEGACY_ID_HEX_LEN]}"
