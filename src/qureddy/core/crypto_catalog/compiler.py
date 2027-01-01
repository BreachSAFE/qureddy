# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Published JSON → validate identities, bindings and NIST references → immutable indexes."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Hashable, Mapping

from qureddy.core.crypto_catalog.models import (
    AlgorithmSpec,
    CatalogDefinition,
    CatalogReceipt,
    ComponentRole,
    CryptoPrimitive,
    DigestScope,
    EntryKind,
    Identifier,
    ProtocolEntry,
    Rating,
    SourceRecord,
    SourceRef,
)
from qureddy.core.crypto_catalog.snapshot import (
    AlgorithmIdentity,
    CryptoCatalogSnapshot,
    ProtocolIdentity,
    ProtocolNamespace,
)

REGISTRY_ID = "breachsafe.crypto"
REGISTRY_FILENAME = "breachsafe-crypto-registry.json"


class CatalogCompileError(ValueError):
    """A stable, path-addressed semantic catalog validation failure."""

    def __init__(self, code: str, path: str, message: str) -> None:
        """Record a stable error code and path before formatting the message."""
        self.code = code
        self.path = path
        super().__init__(f"{code} at {path}: {message}")


def _canonical_sha256(definition: CatalogDefinition) -> str:
    """Return a deterministic digest for an in-memory catalog definition."""
    data = definition.model_dump(mode="json", by_alias=True, exclude_none=True)
    canonical = json.dumps(data, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    return hashlib.sha256(canonical.encode()).hexdigest()


def _add_unique[Value](
    index: dict[str, Value],
    key: str,
    value: Value,
    *,
    code: str,
    path: str,
) -> None:
    """Add one canonical ID or raise a stable duplicate error."""
    if key in index:
        raise CatalogCompileError(code, path, f"duplicate identifier {key!r}")
    index[key] = value


def _register_case_policy[Namespace: Hashable](
    policies: dict[Namespace, bool],
    namespace: Namespace,
    identifier: Identifier,
    *,
    path: str,
) -> None:
    """Require one case policy for every identifier namespace."""
    current = policies.get(namespace)
    if current is not None and current != identifier.case_sensitive:
        raise CatalogCompileError(
            "identifier_case_policy_conflict",
            path,
            "one namespace must use one case policy",
        )
    policies[namespace] = identifier.case_sensitive


def _normalized(identifier: Identifier) -> str:
    """Normalize one identifier according to its declared case policy."""
    return identifier.value if identifier.case_sensitive else identifier.value.casefold()


_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")


def _validate_source_ref(
    sources: Mapping[str, SourceRecord], source_ref: SourceRef, *, path: str
) -> None:
    """Require one source reference to resolve to a verified source record."""
    source = sources.get(source_ref.source_id)
    if source is None:
        raise CatalogCompileError(
            "unresolved_source_reference",
            path,
            f"source {source_ref.source_id!r} does not exist",
        )
    if not source.verified:
        raise CatalogCompileError(
            "unverified_source_reference",
            path,
            f"source {source_ref.source_id!r} is not verified",
        )


def _validate_ratings(
    sources: Mapping[str, SourceRecord], ratings: tuple[Rating, ...], *, path: str
) -> None:
    """Require every rating source reference to resolve atomically."""
    for rating_index, rating in enumerate(ratings):
        for ref_index, source_ref in enumerate(rating.source_refs):
            _validate_source_ref(
                sources,
                source_ref,
                path=f"{path}.ratings[{rating_index}].source_refs[{ref_index}]",
            )


def _compile_algorithms(
    definition: CatalogDefinition,
    sources: Mapping[str, SourceRecord],
) -> tuple[dict[str, AlgorithmSpec], dict[AlgorithmIdentity, AlgorithmSpec], dict[str, bool]]:
    """Compile canonical algorithm and alias indexes."""
    algorithms: dict[str, AlgorithmSpec] = {}
    identities: dict[AlgorithmIdentity, AlgorithmSpec] = {}
    policies: dict[str, bool] = {}
    for index, algorithm in enumerate(definition.algorithms):
        path = f"algorithms[{index}]"
        _add_unique(
            algorithms,
            algorithm.id,
            algorithm,
            code="duplicate_algorithm_id",
            path=f"{path}.id",
        )
        for ref_index, source_ref in enumerate(algorithm.fact_source_refs):
            _validate_source_ref(
                sources,
                source_ref,
                path=f"{path}.fact_source_refs[{ref_index}]",
            )
        _validate_ratings(sources, algorithm.ratings, path=path)
        for identifier_index, identifier in enumerate(algorithm.identifiers):
            identifier_path = f"{path}.identifiers[{identifier_index}]"
            _register_case_policy(policies, identifier.namespace, identifier, path=identifier_path)
            key = (identifier.namespace, _normalized(identifier))
            if key in identities:
                raise CatalogCompileError(
                    "duplicate_algorithm_identifier",
                    identifier_path,
                    f"identifier {key!r} is already assigned",
                )
            identities[key] = algorithm
    return algorithms, identities, policies


def _digest_primitive(
    kind: EntryKind, role: ComponentRole, primitive: CryptoPrimitive | None
) -> bool:
    """XOF is eligible only as the registered digest of a digest entry."""
    if primitive is CryptoPrimitive.HASH:
        return True
    return (kind, role, primitive) == (EntryKind.DIGEST, ComponentRole.DIGEST, CryptoPrimitive.XOF)


def _validate_components(
    entry: ProtocolEntry, algorithms: Mapping[str, AlgorithmSpec], path: str
) -> None:
    """Reject dangling component IDs and invalid exchange hash roles before indexing."""
    for use_index, use in enumerate(entry.algorithms):
        if use.algorithm_id not in algorithms:
            raise CatalogCompileError(
                "unresolved_algorithm_reference",
                f"{path}.algorithms[{use_index}].algorithm_id",
                f"algorithm {use.algorithm_id!r} does not exist",
            )
        if (
            entry.kind is EntryKind.SIGNATURE
            and use.role is ComponentRole.AUTHENTICATION
            and algorithms[use.algorithm_id].facts.primitive is not CryptoPrimitive.SIGNATURE
        ):
            raise CatalogCompileError(
                "invalid_signature",
                f"{path}.algorithms[{use_index}]",
                "signature authentication requires a signature primitive",
            )
        if use.role in {
            ComponentRole.EXCHANGE_HASH,
            ComponentRole.DIGEST,
            ComponentRole.INTERNAL_HASH,
        } and not _digest_primitive(
            entry.kind, use.role, algorithms[use.algorithm_id].facts.primitive
        ):
            raise CatalogCompileError(
                f"invalid_{use.role.value}",
                f"{path}.algorithms[{use_index}]",
                "a digest role must resolve to a hash primitive",
            )


def _compile_protocol_entries(
    definition: CatalogDefinition,
    algorithms: Mapping[str, AlgorithmSpec],
    sources: Mapping[str, SourceRecord],
) -> tuple[
    dict[str, ProtocolEntry],
    dict[ProtocolIdentity, ProtocolEntry],
    dict[ProtocolNamespace, bool],
]:
    """Compile protocol entries after validating their algorithm graph."""
    entries: dict[str, ProtocolEntry] = {}
    identities: dict[ProtocolIdentity, ProtocolEntry] = {}
    policies: dict[ProtocolNamespace, bool] = {}
    for index, entry in enumerate(definition.protocol_entries):
        path = f"protocol_entries[{index}]"
        _add_unique(
            entries,
            entry.id,
            entry,
            code="duplicate_protocol_entry_id",
            path=f"{path}.id",
        )
        _validate_components(entry, algorithms, path)
        for ref_index, ref in enumerate(entry.source_refs):
            _validate_source_ref(sources, ref, path=f"{path}.source_refs[{ref_index}]")
        _validate_ratings(sources, entry.ratings, path=path)
        for identifier_index, identifier in enumerate(entry.identifiers):
            identifier_path = f"{path}.identifiers[{identifier_index}]"
            namespace = (entry.protocol, identifier.namespace)
            _register_case_policy(policies, namespace, identifier, path=identifier_path)
            key = (entry.protocol, identifier.namespace, _normalized(identifier))
            if key in identities:
                raise CatalogCompileError(
                    "duplicate_protocol_identifier",
                    identifier_path,
                    f"identifier {key!r} is already assigned",
                )
            identities[key] = entry
    return entries, identities, policies


def _build_receipt(
    definition: CatalogDefinition,
    *,
    content_sha256: str | None,
    digest_scope: DigestScope | None,
) -> CatalogReceipt:
    """Bind the catalog identity to canonical definition or published bytes."""
    if content_sha256 is not None and not _SHA256_PATTERN.fullmatch(content_sha256):
        raise CatalogCompileError(
            "invalid_published_digest",
            "receipt.sha256",
            "published bytes require a lowercase SHA-256 digest",
        )
    if content_sha256 is None and digest_scope is DigestScope.PUBLISHED_BYTES:
        raise CatalogCompileError(
            "missing_published_digest",
            "receipt.sha256",
            "published bytes require a caller-supplied digest",
        )
    if content_sha256 is not None and digest_scope is DigestScope.CANONICAL_DEFINITION:
        raise CatalogCompileError(
            "digest_scope_mismatch",
            "receipt.digest_scope",
            "a supplied content digest represents published bytes",
        )
    resolved_scope = digest_scope or (
        DigestScope.PUBLISHED_BYTES
        if content_sha256 is not None
        else DigestScope.CANONICAL_DEFINITION
    )
    return CatalogReceipt(
        registry_id=definition.registry_id,
        registry_version=definition.registry_version,
        sha256=content_sha256 if content_sha256 is not None else _canonical_sha256(definition),
        digest_scope=resolved_scope,
    )


# These anchors belong to the reader and stay independent of the incoming document.
_GUIDANCE_SHA256 = "1a30bdca13be43a291cb9233aa3da3abe62fc69d75518acb13e66ca201f76ced"
_IDENTITIES_SHA256 = "34ea2dea3b32f900d8805f7500ad044a96d4973317b78effc5d7800716963bad"
_ASSIGNMENTS_SHA256 = "0c1df67f09641ed411c4ebc18ca6cbca9ae113e5b5eecfdd58cfc1f1e463491c"


def _aliases(row: AlgorithmSpec | ProtocolEntry) -> list[tuple[str, str, bool]]:
    """Keep the exact spelling and effective case policy in the reviewed profile."""
    return sorted((i.namespace, i.value, i.case_sensitive) for i in row.identifiers)


def _profile_digest(rows: list[tuple[object, ...]]) -> str:
    """Sort by unique stable ID and use the compact UTF-8 representation."""
    data = json.dumps(sorted(rows), sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(data.encode()).hexdigest()


def _check_guidance(definition: CatalogDefinition, sources: Mapping[str, SourceRecord]) -> None:
    """Bind rules, scoped references and NIST provenance independently of algorithm facts."""
    refs = {}
    for algorithm in definition.algorithms:
        ref = algorithm.nist_ref
        if ref is None:
            continue
        record = definition.nist_records.get(ref.record_id)
        if record is None or max(ref.status_indices) >= len(record.status):
            raise CatalogCompileError("invalid_guidance", algorithm.id, "missing record or rule")
        refs[algorithm.id] = ref.model_dump(mode="json", exclude_unset=True)
    if definition.registry_id != REGISTRY_ID:
        return
    records = {
        key: record.model_dump(mode="json", by_alias=True, exclude_unset=True)
        for key, record in definition.nist_records.items()
    }
    source = sources.get("nist")
    profile: list[tuple[object, ...]] = [
        ("records", records),
        (
            "publications",
            {
                key: pub.model_dump(mode="json", exclude_unset=True)
                for key, pub in definition.nist_publications.items()
            },
        ),
        ("references", refs),
        ("nist", source.sha256 if source else None),
    ]
    if _profile_digest(profile) != _GUIDANCE_SHA256:
        raise CatalogCompileError(
            "unreviewed_guidance", "nist_records", "NIST guidance or its bindings changed"
        )


def _check_published_profile(definition: CatalogDefinition) -> None:
    """Check exact identities and assignments after validating graph references."""
    if definition.registry_id != REGISTRY_ID:
        return
    identities: list[tuple[object, ...]] = []
    for spec in definition.algorithms:
        if not spec.fact_source_refs:
            raise CatalogCompileError(
                "uncited_identity", spec.id, "published identities require a source reference"
            )
        facts = spec.facts.model_dump(mode="json", exclude_none=True)
        identities.append(
            (
                spec.id,
                spec.name,
                _aliases(spec),
                facts,
                [r.model_dump(mode="json", exclude_unset=True) for r in spec.fact_source_refs],
            )
        )
    if _profile_digest(identities) != _IDENTITIES_SHA256:
        raise CatalogCompileError(
            "unreviewed_identities", "algorithms", "identities, aliases or facts changed"
        )
    assignments: list[tuple[object, ...]] = [
        (
            entry.id,
            entry.protocol,
            entry.kind,
            _aliases(entry),
            [r.model_dump(mode="json", exclude_unset=True) for r in entry.source_refs],
            sorted((part.role, part.algorithm_id) for part in entry.algorithms),
            entry.breachsafe_policy.model_dump(mode="json") if entry.breachsafe_policy else None,
        )
        for entry in definition.protocol_entries
    ]
    if _profile_digest(assignments) != _ASSIGNMENTS_SHA256:
        raise CatalogCompileError(
            "unreviewed_assignments", "protocol_entries", "identifiers, roles or policy changed"
        )


def compile_catalog(
    definition: CatalogDefinition,
    *,
    content_sha256: str | None = None,
    digest_scope: DigestScope | None = None,
) -> CryptoCatalogSnapshot:
    """Validate references and compile one atomic immutable catalog snapshot."""
    sources: dict[str, SourceRecord] = {}
    for index, source in enumerate(definition.sources):
        _add_unique(
            sources,
            source.id,
            source,
            code="duplicate_source_id",
            path=f"sources[{index}].id",
        )
    algorithms, algorithm_identities, algorithm_policies = _compile_algorithms(
        definition,
        sources,
    )
    entries, protocol_identities, protocol_policies = _compile_protocol_entries(
        definition,
        algorithms,
        sources,
    )
    _check_published_profile(definition)
    _check_guidance(definition, sources)
    for index, vendor_id in enumerate(definition.ike_vendor_ids):
        for ref in vendor_id.source_refs:
            _validate_source_ref(sources, ref, path=f"ike_vendor_ids[{index}].source_refs")
    receipt = _build_receipt(
        definition,
        content_sha256=content_sha256,
        digest_scope=digest_scope,
    )
    return CryptoCatalogSnapshot(
        nist_records=definition.nist_records,
        publications=definition.nist_publications,
        algorithms_by_id=algorithms,
        algorithm_identifiers=algorithm_identities,
        algorithm_case_policy=algorithm_policies,
        protocol_entries_by_id=entries,
        protocol_identifiers=protocol_identities,
        protocol_case_policy=protocol_policies,
        vendor_ids=definition.ike_vendor_ids,
        receipt=receipt,
    )


def compile_published(raw: bytes) -> CryptoCatalogSnapshot:
    """Give signed imports and packaged reads one boundary and the same byte receipt."""
    definition = CatalogDefinition.model_validate_json(raw, by_alias=True, by_name=False)
    if definition.registry_id != REGISTRY_ID:
        raise ValueError(f"Expected registry_id {REGISTRY_ID}")
    if not definition.nist_publications or any(not s.verified for s in definition.sources):
        raise ValueError("Published catalogs require verified sources and NIST publications")
    rows: tuple[AlgorithmSpec | ProtocolEntry, ...] = (
        *definition.algorithms,
        *definition.protocol_entries,
    )
    for row in rows:
        if "ratings" in row.model_fields_set or not row.identifiers:
            raise ValueError(f"Expected unrated, identified registry row {row.id}")
    return compile_catalog(definition, content_sha256=hashlib.sha256(raw).hexdigest())
