# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""``qureddy:``-namespaced ``metadata.properties`` emitters for the CBOM.

These functions append QuReddy provenance to ``bom.metadata`` (the local
OpenSSL capability flags, scan status/target identity, the evidence trail,
and per-finding verdicts). They are split out of ``cbom.py`` to keep that
module under the file-size ceiling; the rendered CBOM is unchanged (#171).

    Finding ──▶ CycloneDX annotation text ──▶ CBOM stdout
       └──────▶ subject-linked verdict properties
"""

from __future__ import annotations

import hashlib
import json
from pathlib import PurePosixPath
from typing import TYPE_CHECKING

from cyclonedx.model import Property

from qureddy.core.registry_identifiers import RegistryIdentifier, format_registry_identifiers
from qureddy.core.ssh_score import SSHScore
from qureddy.output.cbom_assets import (
    ENDPOINT_REF,
    algorithm_ref,
    protocol_ref,
    ssh_compression_ref,
)
from qureddy.output.cbom_components import certificate_component_ref
from qureddy.output.cbom_findings import _stable_evidence_keys
from qureddy.output.cbom_ike_metadata import add_ike_probe_properties
from qureddy.output.cbom_interpretation import add_interpretation_properties
from qureddy.output.cbom_provenance import encode_provenance_context
from qureddy.output.cbom_public_key import classify_public_key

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
    properties = [
        Property(name="qureddy:collector.role", value="local-probe-runtime"),
        Property(
            name="qureddy:openssl.supports_tls13_groups",
            value=str(dependency.supports_tls13_groups).lower(),
        ),
        Property(
            name="qureddy:openssl.supports_x25519mlkem768",
            value=str(dependency.supports_x25519mlkem768).lower(),
        ),
    ]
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
    """Mirror scan.status/readiness/failure_category onto bom.metadata.properties.

    `bom.metadata.properties` is the standard CycloneDX extension point.
    Without this, a CBOM from a hard-failed scan (e.g. tls_handshake_failed)
    is structurally indistinguishable from a successful-but-sparse one —
    both can contain a real, valid certificate component (the certificate
    probe in cli.py runs independently of the main scan's forced-group
    probes and can succeed even when they fail), and there was previously
    no field anywhere in the CBOM itself recording that the scan failed.
    A consumer that stores/forwards only the CBOM JSON (no external exit
    code) had no way to tell these apart (issue #195).

    The readiness verdict is qureddy's headline conclusion and is carried in
    `--format json`; emitting it here keeps the CBOM self-describing so a
    consumer sees what qureddy concluded without re-deriving it (issue #132).
    """
    bom.metadata.properties.add(Property(name="qureddy:scan.status", value=result.scan.status))
    bom.metadata.properties.add(
        Property(name="qureddy:scan.readiness", value=result.summary.readiness.value)
    )
    for property_ in _nist_category_properties(result.summary):
        bom.metadata.properties.add(property_)
    identifier_context = _scan_identifier_context(result)
    if identifier_context:
        bom.metadata.properties.add(
            Property(name="qureddy:scan.protocol_identifiers", value=identifier_context)
        )
    if result.summary.nist_quantum_security_level_max is not None:
        bom.metadata.properties.add(
            Property(
                name="qureddy:scan.nist_quantum_security_level_max",
                value=str(result.summary.nist_quantum_security_level_max),
            )
        )
    if result.summary.interpretation is not None:
        add_interpretation_properties(bom, result.summary.interpretation)
    _add_provenance_properties(bom, result)
    _add_rollup_properties(bom, result)
    _add_coverage_properties(bom, result)
    add_ike_probe_properties(bom, result, reproducible=reproducible)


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


def _add_rollup_properties(bom: Bom, result: ScanResult) -> None:
    """Add compatibility rollup fields consumed by existing CBOM clients."""
    # #309: the JSON summary rollup (finding_count + highest_severity) belongs in the CBOM too,
    # so a consumer that keys on the CBOM alone (breachsafe-ux) never falls back to native JSON.
    bom.metadata.properties.add(
        Property(name="qureddy:scan.finding_count", value=str(result.summary.finding_count))
    )
    if result.summary.highest_severity is not None:
        bom.metadata.properties.add(
            Property(
                name="qureddy:scan.highest_severity",
                value=result.summary.highest_severity.value,
            )
        )
    if result.summary.failure_category is not None:
        bom.metadata.properties.add(
            Property(
                name="qureddy:scan.failure_category",
                value=result.summary.failure_category.value,
            )
        )
    # QuScore: 300-850 PQC readiness score with rating breakdown
    if result.summary.quscore is not None:
        quscore = result.summary.quscore
        bom.metadata.properties.add(Property(name="qureddy:scan.quscore", value=str(quscore.score)))
        bom.metadata.properties.add(
            Property(name="qureddy:scan.quscore_rating", value=quscore.rating.value)
        )
        if isinstance(quscore, SSHScore):
            for key, value in (("scope", quscore.scope), ("method", quscore.method)):
                bom.metadata.properties.add(
                    Property(name=f"qureddy:scan.quscore_{key}", value=value)
                )
    elif result.summary.quscore_reason:
        bom.metadata.properties.add(
            Property(name="qureddy:scan.quscore_reason", value=result.summary.quscore_reason)
        )


def _add_coverage_properties(bom: Bom, result: ScanResult) -> None:
    """Preserve collector coverage as one parseable metadata property per lane."""
    for receipt in result.coverage:
        value = {
            "collector": receipt.collector,
            "runtime": receipt.runtime,
            "scope": receipt.scope,
            "state": receipt.state.value,
            "reason": receipt.reason,
        }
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
    result: ScanResult, *, reproducible: bool
) -> dict[str, list[dict[str, str]]]:
    """Map each crypto asset's bom-ref to its CycloneDX evidence occurrences (#287).

    Replaces the flat ``qureddy:evidence.NN.*`` metadata block: each observation is
    attached to the component it is about (``component.evidence.occurrences``), restoring
    the evidence->asset linkage the flat form dropped. Probe provenance (observation,
    role, expected group, return code, command digest) rides in ``additionalContext`` as a
    strict ``key=value`` grammar (#307) — see docs/reference/cbom-occurrence-provenance.md;
    the per-run duration is omitted in reproducible mode (#162). Evidence with no
    algorithm/protocol subject (e.g. a bare failure record) attaches to the endpoint.
    Each occurrence location names the scanned target; scanner provenance remains
    available as the ``source`` additional-context field.
    """
    occurrences: dict[str, list[dict[str, str]]] = {}
    evidence_keys = _stable_evidence_keys(result)
    for evidence in result.evidence:
        name = evidence.negotiated_group or evidence.cipher_suite
        if evidence.evidence_type == "email.dkim.signature":
            name = evidence.algorithm
        elif result.target.scheme == "email" and evidence.evidence_type == "tls.negotiation":
            # A suite is decomposed into multiple primitives. Without a group,
            # attach the occurrence to the protocol instead of a missing suite ref.
            name = evidence.negotiated_group
        elif evidence.protocol == "ike" and evidence.algorithm:
            # IKE transform evidence uses ``algorithm`` rather than the
            # TLS/SSH negotiated-group fields.  Keep it attached to the
            # emitted transform component for protocol-to-algorithm evidence
            # consumers (#1054).
            name = evidence.algorithm
        if name:
            ref = _occurrence_subject_ref(evidence, name)
        elif evidence.protocol_version:
            ref = protocol_ref(evidence.protocol, evidence.protocol_version)
        else:
            # #326: evidence with no crypto subject (a bare failure/probe record) attaches to
            # the endpoint so every evidence item maps to an occurrence — no silent drop.
            ref = ENDPOINT_REF
        fields = _provenance_fields(
            evidence,
            name,
            evidence_key=evidence_keys[evidence.id],
            reproducible=reproducible,
        )
        occurrence = {
            "location": result.target.locator,
            "additionalContext": encode_provenance_context(fields),
        }
        for occurrence_ref in _occurrence_refs(evidence, ref):
            entries = occurrences.setdefault(occurrence_ref, [])
            if occurrence not in entries:
                entries.append(occurrence)
    return occurrences


def _occurrence_subject_ref(evidence: Evidence, name: str) -> str:
    """Return the emitted component ref for an evidence subject."""
    if evidence.evidence_type == "ssh.compression":
        return ssh_compression_ref(name)
    return algorithm_ref(name)


def _occurrence_refs(evidence: Evidence, default_ref: str) -> tuple[str, ...]:
    """Return each emitted asset ref described by one evidence record (#796)."""
    certificate = evidence.certificate_record
    if certificate is None:
        return (default_ref,)
    refs = [certificate_component_ref(certificate)]
    if certificate.signature_algorithm != "UNKNOWN":
        refs.append(algorithm_ref(certificate.signature_algorithm))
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
    """Render one evidence item's probe provenance as the strict ``key=value`` field list (#307).

    Strict "key=value" pairs (joined by "; " by the caller) so a consumer reads each provenance
    field without scraping prose — the fragility the flat layer had, in miniature. Keys are
    lower_snake_case; no value contains "; " or "=", so split-then-partition is a total parse.
    Grammar contract: docs/reference/cbom-occurrence-provenance.md.
    """
    fields: list[tuple[str, str]] = [
        ("evidence_id", evidence_key),
        ("observation", evidence.observation_type.value),
        ("evidence_type", evidence.evidence_type),
        ("confidence", evidence.confidence.value),  # #326: preserve confidence as a field
        ("source", evidence.source),
    ]
    if evidence.runtime:
        fields.append(("runtime", evidence.runtime))
    # #326: co-observed cipher suite as a field (when it isn't already the occurrence subject).
    if evidence.cipher_suite and evidence.cipher_suite != name:
        fields.append(("cipher_suite", evidence.cipher_suite))
    fields.extend(_probe_context_fields(evidence))
    fields.extend(_ike_context_fields(evidence))
    probe = evidence.probe_result
    if probe is not None:
        executable = (
            PurePosixPath(probe.command.executable).name
            if reproducible
            else probe.command.executable
        )
        command = " ".join([executable, *probe.command.args])
        # Full digest (not truncated) so it keeps the reproducibility guarantee: the
        # command is attributed by basename, not host path, and bytes stay stable (#207).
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
    return fields


def _ike_context_fields(evidence: Evidence) -> list[tuple[str, str]]:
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
    if evidence.return_code is not None:
        fields.append(("return_code", str(evidence.return_code)))
    if evidence.duration_ms is not None:
        fields.append(("duration_ms", str(evidence.duration_ms)))
    return fields


def _identifier_context(evidence: Evidence) -> str:
    """Encode canonical registry identifiers for strict CBOM context."""
    return format_registry_identifiers(evidence.protocol_identifiers)
