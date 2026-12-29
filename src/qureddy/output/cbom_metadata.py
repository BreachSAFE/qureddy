# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""``qureddy:``-namespaced ``metadata.properties`` emitters for the CBOM.

Local runtime → tool provenance
Scan and target → metadata properties, including signature observations
Evidence → stable CBOM references shared by observations and occurrences
"""

from __future__ import annotations

import hashlib
import json
from pathlib import PurePosixPath
from typing import TYPE_CHECKING

from cyclonedx.model import Property

from qureddy.core.pqc import pq_kem_category
from qureddy.core.probe_models import OPENSSL_SUPPORT_FIELDS
from qureddy.core.quscore import QuScoreResult, negotiated_pq_groups, path_protection
from qureddy.core.registry_identifiers import RegistryIdentifier, format_registry_identifiers
from qureddy.output.cbom_assets import (
    ENDPOINT_REF,
    algorithm_ref,
    protocol_ref,
    ssh_compression_ref,
)
from qureddy.output.cbom_components import certificate_component_ref, certificate_signature_ref
from qureddy.output.cbom_findings import _stable_evidence_keys, emitted_subject_ref
from qureddy.output.cbom_ike_metadata import add_ike_probe_properties
from qureddy.output.cbom_interpretation import add_interpretation_properties
from qureddy.output.cbom_protocol import is_protocol_observation, protocol_cipher_name
from qureddy.output.cbom_provenance import encode_provenance_context
from qureddy.output.cbom_public_key import classify_public_key
from qureddy.output.tls_assessment import tls_details, tls_trust

if TYPE_CHECKING:
    from cyclonedx.model.bom import Bom

    from qureddy.core.models import (
        Evidence,
        ExternalToolDependency,
        OpenSSLDependency,
        ScanResult,
        ScanSummary,
    )


def openssl_tool_properties(
    dependency: OpenSSLDependency, *, reproducible: bool = False
) -> list[Property]:
    """Carry the local OpenSSL capability flags (and path) onto the tool component.

    The CBOM kept only openssl's version, dropping the flags JSON's dependencies[]
    carries. Those flags decide whether a "no hybrid found" result is a real negative
    or a prober blind-spot: a consumer can't trust the inventory without them (#151).
    Only the executable basename is emitted. Absolute local paths are host-specific
    and disclose filesystem layout (#1230); reproducible mode omits it entirely.
    """
    properties = [Property(name="qureddy:collector.role", value="local-probe-runtime")]
    measured = dependency.model_dump(mode="json", include=set(OPENSSL_SUPPORT_FIELDS))
    for name, value in measured.items():
        properties.append(Property(name=f"qureddy:openssl.{name}", value=str(value).lower()))
    if dependency.path is not None and not reproducible:
        properties.append(
            Property(name="qureddy:openssl.path", value=_local_executable_name(dependency.path))
        )
    return properties


def tool_dependency_properties(
    dependency: ExternalToolDependency, *, reproducible: bool = False
) -> list[Property]:
    """Carry generic external-tool provenance without host paths in deterministic mode."""
    properties = [Property(name="qureddy:collector.role", value="external-tool-adapter")]
    if dependency.path is not None and not reproducible:
        properties.append(
            Property(name="qureddy:collector.path", value=_local_executable_name(dependency.path))
        )
    return properties


def _local_executable_name(path: str) -> str:
    """Return a path-free executable label for published CBOM provenance."""
    return path.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1] or "unknown"


def add_scan_status_properties(bom: Bom, result: ScanResult, *, reproducible: bool = False) -> None:
    """Keep scan status, domain readiness and a scoped grade independent.

    Even a failed scan can return certificate evidence (#195). A consumer
    must read the verdict directly, never from the first inventory item.
    """
    bom.metadata.properties.add(Property(name="qureddy:scan.status", value=result.scan.status))
    for property_ in _nist_category_properties(result.summary):
        bom.metadata.properties.add(property_)
    identifier_context = _scan_identifier_context(result)
    if identifier_context:
        bom.metadata.properties.add(
            Property(name="qureddy:scan.protocol_identifiers", value=identifier_context)
        )
    evidence_keys = _stable_evidence_keys(result)
    if result.scan.scanner_name == "tls":
        for key, field in tls_trust(result).items():
            value = evidence_keys[field] if key == "source" else field
            bom.metadata.properties.add(Property(name=f"qureddy:scan.tls_trust_{key}", value=value))
    if observations := result.summary.signature_exposure:
        rows = [
            item.model_dump(mode="json") | {"evidence_id": evidence_keys[item.evidence_id]}
            for item in observations
        ]
        value = json.dumps(rows, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
        bom.metadata.properties.add(Property(name="qureddy:scan.signature_exposure", value=value))
    # Direct DNS already carries source IDs in qureddy:dns.policy_factors.
    score = result.summary.quscore
    if score and score.scope != "dns" and score.factors:
        details = score.model_dump(mode="json", include={"factors"})
        for factor in details["factors"]:
            if factor["source"] is not None:
                factor["source"] = evidence_keys[factor["source"]]
        value = json.dumps(details, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
        bom.metadata.properties.add(Property(name="qureddy:scan.quscore_factors", value=value))
    if isinstance(score, QuScoreResult):
        _add_tls_details(bom, result, score, evidence_keys)
    add_interpretation_properties(bom, result.summary)
    _add_provenance_properties(bom, result)
    _add_rollup_properties(bom, result.summary)
    _add_coverage_properties(bom, result, reproducible=reproducible)
    add_ike_probe_properties(bom, result, reproducible=reproducible)


def _add_tls_details(
    bom: Bom, result: ScanResult, score: QuScoreResult, evidence_keys: dict[str, str]
) -> None:
    """Cite the actual fallback probe separately from the path that earned points."""
    for key, detail in tls_details(result, score).items():
        value = evidence_keys[detail] if key == "fallback_source" else detail
        bom.metadata.properties.add(Property(name=f"qureddy:scan.quscore_{key}", value=value))
    groups = [
        {
            "group": name,
            **({"kem": kem[0]} if (kem := pq_kem_category(name)) else {}),
            "protection": path_protection(row),
            "evidence_id": evidence_keys[row.id],
            "nist_level": row.nist_quantum_security_level,
        }
        for name, row in negotiated_pq_groups(result.evidence).items()
    ]
    if groups:
        value = json.dumps(groups, sort_keys=True, separators=(",", ":"))
        bom.metadata.properties.add(Property(name="qureddy:scan.tls_groups", value=value))


def _nist_category_properties(summary: ScanSummary) -> tuple[Property, ...]:
    """Project every scan-level NIST category as a CycloneDX multi-value property."""
    properties = [
        Property(name="qureddy:scan.nist_quantum_security_level", value=str(level))
        for level in summary.nist_quantum_security_levels or ()
    ]
    if summary.nist_levels is not None:
        properties.extend(
            Property(name=f"qureddy:scan.nist.{basis}", value=str(level))
            for basis, level in summary.nist_levels.model_dump(exclude_none=True).items()
        )
    return tuple(properties)


def _scan_identifier_context(result: ScanResult) -> str:
    """Return one deterministic rollup of identifiers preserved in this scan."""
    identifiers = {
        (identifier.namespace, identifier.value, identifier.case_sensitive)
        for item in result.assets
        for identifier in item.protocol_identifiers
    }
    identifiers.update(
        (identifier.namespace, identifier.value, identifier.case_sensitive)
        for item in result.evidence
        for identifier in item.protocol_identifiers
    )
    identifiers.update(
        (identifier.namespace, identifier.value, identifier.case_sensitive)
        for item in result.findings
        for identifier in item.protocol_identifiers
    )
    return format_registry_identifiers(
        RegistryIdentifier(namespace=namespace, value=value, case_sensitive=case_sensitive)
        for namespace, value, case_sensitive in sorted(identifiers)
    )


def _add_provenance_properties(bom: Bom, result: ScanResult) -> None:
    """Add advisory build provenance, preserving unavailable values as absent."""
    if result.scan.provenance is not None:
        provenance = result.scan.provenance
        pairs = [("qureddy:provenance.distribution", provenance.distribution)]
        if provenance.source_revision is not None:
            pairs.append(("qureddy:provenance.source_revision", provenance.source_revision))
        if provenance.source_dirty is not None:
            pairs.append(("qureddy:provenance.source_dirty", str(provenance.source_dirty).lower()))
        if provenance.container_digest is not None:
            pairs.append(("qureddy:provenance.container_digest", provenance.container_digest))
        for name, value in pairs:
            bom.metadata.properties.add(Property(name=name, value=value))


def _add_rollup_properties(bom: Bom, summary: ScanSummary) -> None:
    """Emit each summary value once, including the method and scope of limited assessments."""
    fields = summary.quscore_metadata() | {
        "readiness": summary.readiness.value,
        "finding_count": summary.finding_count,
    }
    if summary.highest_severity is not None:
        fields["highest_severity"] = summary.highest_severity.value
    if summary.failure_category is not None:
        fields["failure_category"] = summary.failure_category.value
    if summary.nist_quantum_security_level_max is not None:
        fields["nist_quantum_security_level_max"] = summary.nist_quantum_security_level_max
    for name, value in fields.items():
        bom.metadata.properties.add(Property(name=f"qureddy:scan.{name}", value=str(value)))


def _add_coverage_properties(bom: Bom, result: ScanResult, *, reproducible: bool) -> None:
    """Preserve collector coverage as one parseable metadata property per lane."""
    for receipt in result.coverage:
        value: dict[str, str | int | None] = {
            "collector": receipt.collector,
            "runtime": receipt.runtime,
            "scope": receipt.scope,
            "state": receipt.state.value,
            "reason": receipt.reason,
        }
        if not reproducible and receipt.duration_ms is not None:
            value["duration_ms"] = receipt.duration_ms
        bom.metadata.properties.add(
            Property(
                name="qureddy:scan.coverage",
                value=json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")),
            )
        )


def add_scan_target_metadata(bom: Bom, result: ScanResult, *, reproducible: bool = False) -> None:
    """Carry scan-identity/timing and structured target fields as metadata.properties.

    JSON exposes these; the CBOM previously kept only the emission timestamp and a
    `host:port` component name, so a CBOM-only consumer lost the scan id, timing,
    attempt count, and (critically) the SNI that determined what was actually
    probed (#152). In ``reproducible`` mode the per-run scan id and start/finish
    times are omitted so the output is content-addressable (#162).
    """
    scan = result.scan
    target = result.target
    pairs: list[tuple[str, str]] = [
        ("qureddy:scan.scanner_name", scan.scanner_name),
        ("qureddy:target.original_input", target.original_input),
        ("qureddy:target.host", target.host),
        ("qureddy:target.scheme", target.scheme),
        ("qureddy:target.locator", target.locator),
    ]
    if not reproducible:
        # total_attempts can vary with transient retries, so it is per-run too.
        pairs = [
            ("qureddy:scan.id", scan.scan_id),
            ("qureddy:scan.total_attempts", str(scan.total_attempts)),
            ("qureddy:scan.started_at", scan.started_at.isoformat()),
            ("qureddy:scan.completed_at", scan.completed_at.isoformat()),
            *pairs,
        ]
        if scan.duration_ms is not None:
            pairs.append(("qureddy:scan.duration_ms", str(scan.duration_ms)))
    if target.port is not None:
        pairs.append(("qureddy:target.port", str(target.port)))
    if target.sni is not None:
        pairs.append(("qureddy:target.sni", target.sni))
    if target.subject is not None:
        pairs.append(("qureddy:target.subject", target.subject))
    if target.starttls_mode is not None:
        pairs.append(("qureddy:target.starttls_mode", target.starttls_mode.value))
    for name, value in pairs:
        bom.metadata.properties.add(Property(name=name, value=value))


def evidence_occurrences(
    result: ScanResult, component_refs: set[str], *, reproducible: bool
) -> dict[str, list[dict[str, str]]]:
    """Link each observation to its emitted component or the endpoint.

    Occurrence additionalContext preserves source evidence and probe provenance.
    Reproducible mode omits per-run duration (#162).
    """
    occurrences: dict[str, list[dict[str, str]]] = {}
    evidence_keys = _stable_evidence_keys(result)
    for evidence in result.evidence:
        name = _occurrence_name(result, evidence, component_refs)
        if name:
            ref = _occurrence_subject_ref(evidence, name)
        elif evidence.protocol_version:
            ref = protocol_ref(evidence.protocol, evidence.protocol_version)
        else:
            ref = ENDPOINT_REF
        fields = _provenance_fields(
            evidence, name, evidence_key=evidence_keys[evidence.id], reproducible=reproducible
        )
        occurrence = {
            "location": result.target.locator,
            "additionalContext": encode_provenance_context(fields),
        }
        subject = emitted_subject_ref(ref, component_refs)
        for occurrence_ref in _occurrence_refs(evidence, subject):
            entries = occurrences.setdefault(occurrence_ref, [])
            if occurrence not in entries:
                entries.append(occurrence)
    return occurrences


def _occurrence_name(
    result: ScanResult, evidence: Evidence, component_refs: set[str]
) -> str | None:
    """Choose an emitted component for the observation, independent of its score."""
    if evidence.evidence_type == "email.dkim.signature":
        return evidence.algorithm
    if result.target.scheme == "email" and evidence.evidence_type == "tls.negotiation":
        # Without a group the occurrence belongs on the protocol, since a suite
        # decomposes into multiple primitives with no single component.
        return evidence.negotiated_group
    # A NOTIFY names an endpoint response. No algorithm component owns it.
    if evidence.protocol == "ike" and evidence.algorithm:
        return None if evidence.evidence_type == "ike.notify" else evidence.algorithm
    name = evidence.negotiated_group or evidence.cipher_suite
    # A decomposed suite belongs to the protocol. Opaque suites keep their own component.
    if (
        name
        and evidence.protocol == "tls"
        and name == protocol_cipher_name(evidence)
        and is_protocol_observation(evidence)
        and algorithm_ref(name) not in component_refs
    ):
        return None
    return name


def _occurrence_subject_ref(evidence: Evidence, name: str) -> str:
    """Return the emitted component ref for an evidence subject."""
    if evidence.evidence_type == "ssh.compression":
        return ssh_compression_ref(name)
    return algorithm_ref(name)


def _occurrence_refs(evidence: Evidence, default_ref: str) -> tuple[str, ...]:
    """Return each emitted asset ref described by one evidence record (#796)."""
    if evidence.dns:
        # Retain the original domain observation and link each distinct matching method.
        return (default_ref, *(algorithm_ref(name) for name in evidence.dns.tlsa_algorithms))
    certificate = evidence.certificate
    if certificate is None:
        return (default_ref,)
    refs = [certificate_component_ref(certificate)]
    if certificate.signature_algorithm != "UNKNOWN":
        refs.append(certificate_signature_ref(certificate))
    public_key = classify_public_key(certificate.public_key_algorithm, certificate.public_key_bits)
    if public_key is not None:
        refs.append(algorithm_ref(public_key.name))
    return tuple(dict.fromkeys(refs))


def _provenance_fields(
    evidence: Evidence,
    name: str | None,
    *,
    evidence_key: str,
    reproducible: bool,
) -> list[tuple[str, str]]:
    """Render the key/value pairs specified in docs/reference/cbom-occurrence-provenance.md."""
    fields: list[tuple[str, str]] = [
        ("evidence_id", evidence_key),
        ("observation", evidence.observation_type.value),
        ("evidence_type", evidence.evidence_type),
        ("confidence", evidence.confidence.value),  # #326: preserve confidence as a field
        ("source", evidence.source),
    ]
    if evidence.runtime:
        fields.append(("runtime", evidence.runtime))
    suite = protocol_cipher_name(evidence)
    if suite and suite != name:
        fields.append(("cipher_suite", suite))
    fields.extend(_probe_context_fields(evidence))
    fields.extend(_ike_context_fields(evidence, reproducible=reproducible))
    probe = evidence.probe_result
    if probe is not None:
        executable = (
            PurePosixPath(probe.command.executable).name
            if reproducible
            else probe.command.executable
        )
        command = " ".join([executable, *probe.command.args])
        # Hash the basename in reproducible mode to exclude host paths (#207).
        fields.extend(
            (
                ("return_code", str(probe.return_code)),
                ("command_sha256", hashlib.sha256(command.encode()).hexdigest()),
            )
        )
        if not reproducible:
            fields.append(("duration_ms", str(probe.duration_ms)))
    return fields


def _probe_context_fields(evidence: Evidence) -> list[tuple[str, str]]:
    """Keep the selection profile and attempt together in the occurrence record."""
    fields: list[tuple[str, str]] = []
    if evidence.probe_role:
        fields.append(("role", evidence.probe_role.value))
    if evidence.ike_exchange_mode is None and evidence.probe_identity:
        fields.append(("probe_identity", evidence.probe_identity))
        if evidence.attempt_number is not None:
            fields.append(("attempt_number", str(evidence.attempt_number)))
    if evidence.expected_group:
        fields.append(("expected", evidence.expected_group))
    if evidence.protocol_identifiers:
        fields.append(("protocol_identifiers", _identifier_context(evidence)))
    if evidence.evidence_type == "ike.notify" and evidence.algorithm:
        fields.append(("notify", evidence.algorithm))
    return fields


def _ike_context_fields(evidence: Evidence, *, reproducible: bool) -> list[tuple[str, str]]:
    """Expose typed IKE context in CBOM occurrence provenance."""
    if evidence.ike_exchange_mode is None:
        return []
    fields = [
        ("ike_exchange_mode", evidence.ike_exchange_mode.value),
        ("transport", evidence.transport.value if evidence.transport is not None else "unknown"),
        (
            "probe_state",
            evidence.probe_state.value if evidence.probe_state is not None else "unknown",
        ),
        ("probe_identity", evidence.probe_identity or "unknown"),
    ]
    if evidence.attempt_number is not None:
        fields.append(("attempt_number", str(evidence.attempt_number)))
    if evidence.probe_result is not None:
        return fields  # The shared probe projection adds exit code and timing once.
    if evidence.return_code is not None:
        fields.append(("return_code", str(evidence.return_code)))
    if not reproducible and evidence.duration_ms is not None:
        fields.append(("duration_ms", str(evidence.duration_ms)))
    return fields


def _identifier_context(evidence: Evidence) -> str:
    """Encode canonical registry identifiers for strict CBOM context."""
    return format_registry_identifiers(evidence.protocol_identifiers)
