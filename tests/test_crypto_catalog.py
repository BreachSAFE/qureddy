# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Contract tests for the protocol-neutral crypto catalog runtime."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import FrozenInstanceError
from datetime import date
from types import MappingProxyType

import pytest
from pydantic import ValidationError

from qureddy.core.crypto_catalog import (
    AlgorithmFacts,
    AlgorithmSpec,
    AlgorithmUse,
    CatalogCompileError,
    CatalogDefinition,
    Classification,
    ComponentRole,
    CryptoPrimitive,
    DigestScope,
    EntryKind,
    Identifier,
    MatchStatus,
    Protocol,
    ProtocolEntry,
    Rating,
    RatingAxis,
    RatingVerdict,
    SourceRecord,
    SourceRef,
    compile_catalog,
)
from qureddy.core.crypto_catalog.builtin import builtin_catalog
from qureddy.core.crypto_catalog.guidance import NistPhase
from qureddy.core.crypto_catalog.models import VendorId
from qureddy.core.dns_tlsa import TLSAAssociation

_DIGEST = "0" * 64


def _source() -> SourceRecord:
    return SourceRecord(
        id="source.fixture",
        kind="test-vector",
        title="Catalog contract fixture",
        uri="https://example.invalid/catalog-fixture",
        release="1",
        retrieved=date(2026, 9, 2),
        sha256=_DIGEST,
        license="PolyForm-Noncommercial-1.0.0",
        verified=True,
    )


def _source_ref() -> SourceRef:
    return SourceRef(source_id="source.fixture", locator="vector-1")


def _definition() -> CatalogDefinition:
    quantum_rating = Rating(
        axis=RatingAxis.QUANTUM,
        verdict=RatingVerdict.QUANTUM_VULNERABLE,
        posture_id="crypto.quantum_vulnerable",
        reason_codes=("classical_key_agreement",),
        source_refs=(_source_ref(),),
    )
    return CatalogDefinition(
        schema_uri="https://breachsafe.io/schemas/breachsafe-crypto-registry.v1.schema.json",
        schema_version="1",
        nist_records={},
        registry_id="breachsafe.fixture",
        registry_version="fixture-1",
        sources=(_source(),),
        algorithms=(
            AlgorithmSpec(
                id="x25519",
                name="X25519",
                identifiers=(Identifier(namespace="standard-name", value="X25519"),),
                facts=AlgorithmFacts(
                    primitive=CryptoPrimitive.KEY_AGREE,
                    classical_security_level=128,
                    curve="curve25519",
                ),
                fact_source_refs=(_source_ref(),),
                ratings=(quantum_rating,),
            ),
            AlgorithmSpec(
                id="ml-kem-768",
                name="ML-KEM-768",
                identifiers=(Identifier(namespace="standard-name", value="ML-KEM-768"),),
                facts=AlgorithmFacts(
                    primitive=CryptoPrimitive.KEM,
                    nist_quantum_security_level=3,
                    parameter_set_identifier="ML-KEM-768",
                ),
                fact_source_refs=(_source_ref(),),
            ),
        ),
        protocol_entries=(
            ProtocolEntry(
                source_refs=(_source_ref(),),
                id="tls.x25519mlkem768",
                protocol=Protocol.TLS,
                kind=EntryKind.KEY_EXCHANGE,
                identifiers=(
                    Identifier(
                        namespace="openssl-group",
                        value="X25519MLKEM768",
                        case_sensitive=False,
                    ),
                ),
                algorithms=(
                    AlgorithmUse(
                        role=ComponentRole.TRADITIONAL_COMPONENT,
                        algorithm_id="x25519",
                    ),
                    AlgorithmUse(
                        role=ComponentRole.POST_QUANTUM_COMPONENT,
                        algorithm_id="ml-kem-768",
                    ),
                ),
            ),
            ProtocolEntry(
                source_refs=(_source_ref(),),
                id="ikev2.ke.36",
                protocol=Protocol.IKE,
                kind=EntryKind.KEY_EXCHANGE,
                identifiers=(Identifier(namespace="iana-ikev2.ke", value="36"),),
                algorithms=(
                    AlgorithmUse(
                        role=ComponentRole.POST_QUANTUM_COMPONENT,
                        algorithm_id="ml-kem-768",
                    ),
                ),
            ),
        ),
    )


def test_compile_builds_immutable_indexes_and_deterministic_receipt() -> None:
    definition = _definition()

    first = compile_catalog(definition)
    second = compile_catalog(definition)

    assert isinstance(first.algorithms_by_id, MappingProxyType)
    assert isinstance(first.protocol_entries_by_id, MappingProxyType)
    assert first.receipt == second.receipt
    assert first.receipt.digest_scope is DigestScope.CANONICAL_DEFINITION
    assert len(first.receipt.sha256) == 64
    with pytest.raises(TypeError):
        first.algorithms_by_id["new"] = definition.algorithms[0]  # type: ignore[index]  # Exercise the runtime mapping guard.
    with pytest.raises(FrozenInstanceError):
        first.receipt = second.receipt  # type: ignore[misc]  # Exercise the runtime frozen guard.


def test_explicit_content_digest_is_identified_as_published_bytes() -> None:
    catalog = compile_catalog(_definition(), content_sha256=_DIGEST)

    assert catalog.receipt.sha256 == _DIGEST
    assert catalog.receipt.digest_scope is DigestScope.PUBLISHED_BYTES


def test_published_digest_scope_requires_supplied_bytes_digest() -> None:
    with pytest.raises(CatalogCompileError) as caught:
        compile_catalog(_definition(), digest_scope=DigestScope.PUBLISHED_BYTES)

    assert caught.value.code == "missing_published_digest"


def test_exact_lookup_preserves_cross_protocol_composition() -> None:
    catalog = compile_catalog(_definition())

    tls = catalog.classify(Protocol.TLS, "openssl-group", "x25519mlkem768")
    tls_original_case = catalog.classify(Protocol.TLS, "openssl-group", "X25519MLKEM768")
    ike = catalog.classify(Protocol.IKE, "iana-ikev2.ke", "36")

    assert tls.match_status is MatchStatus.EXACT
    assert tls.protocol_entry_id == "tls.x25519mlkem768"
    assert tls.algorithm_ids == ("x25519", "ml-kem-768")
    assert [rating.verdict for rating in tls.ratings] == [RatingVerdict.QUANTUM_VULNERABLE]
    assert tls_original_case.protocol_entry_id == tls.protocol_entry_id
    assert ike.match_status is MatchStatus.EXACT
    assert ike.protocol_entry_id == "ikev2.ke.36"
    assert ike.algorithm_ids == ("ml-kem-768",)
    assert ike.ratings == ()
    resolved = catalog.resolve_algorithm("standard-name", "X25519")
    assert resolved is not None
    assert resolved.id == "x25519"


def test_unknown_identifier_is_lossless_and_cannot_create_a_rating() -> None:
    catalog = compile_catalog(_definition())

    classified = catalog.classify(Protocol.IKE, "iana-ikev2.ke", "65000")

    assert classified.match_status is MatchStatus.UNKNOWN
    assert classified.raw_identifier == "65000"
    assert classified.protocol_entry_id is None
    assert classified.algorithm_ids == ()
    assert classified.ratings == ()


def test_classification_status_cannot_claim_inconsistent_content() -> None:
    receipt = compile_catalog(_definition()).receipt

    with pytest.raises(ValidationError, match="unknown match cannot carry resolved content"):
        Classification(
            match_status=MatchStatus.UNKNOWN,
            protocol=Protocol.IKE,
            namespace="iana-ikev2.ke",
            raw_identifier="65000",
            algorithm_ids=("ml-kem-768",),
            receipt=receipt,
        )
    with pytest.raises(ValidationError, match="exact match requires"):
        Classification(
            match_status=MatchStatus.EXACT,
            protocol=Protocol.IKE,
            namespace="iana-ikev2.ke",
            raw_identifier="36",
            protocol_entry_id="ikev2.ke.36",
            receipt=receipt,
        )
    with pytest.raises(ValidationError, match="family-only match cannot carry"):
        Classification(
            match_status=MatchStatus.FAMILY_ONLY,
            protocol=Protocol.IKE,
            namespace="iana-ikev2.ke",
            raw_identifier="36",
            protocol_entry_id="ikev2.ke.36",
            receipt=receipt,
        )


def test_models_reject_unknown_fields_and_invalid_quantum_levels() -> None:
    with pytest.raises(ValidationError, match="Reversed NIST status interval"):
        NistPhase.model_validate(
            {"status": "deprecated", "from": "2031-01-01", "until": "2030-12-31"}
        )
    with pytest.raises(ValidationError, match="extra_forbidden"):
        AlgorithmFacts.model_validate({"primitive": "kem", "private_rating": "safe"})
    with pytest.raises(ValidationError, match="less_than_equal"):
        AlgorithmFacts(
            primitive=CryptoPrimitive.KEM,
            nist_quantum_security_level=6,
        )
    assert (
        AlgorithmFacts(
            primitive=CryptoPrimitive.OTHER,
            nist_quantum_security_level=5,
        ).nist_quantum_security_level
        == 5
    )
    with pytest.raises(ValidationError, match="source URI must be absolute"):
        SourceRecord.model_validate({**_source().model_dump(), "uri": "relative/source"})
    with pytest.raises(ValidationError, match="control character"):
        Identifier(namespace="wire-name", value="invalid\nidentifier")
    with pytest.raises(ValidationError, match="source locator must contain visible text"):
        SourceRef(source_id="source.fixture", locator=" \t")
    with pytest.raises(ValidationError, match="control character"):
        SourceRef(source_id="source.fixture", locator="section\n2")


def test_catalog_claims_require_verified_source_records() -> None:
    with pytest.raises(ValidationError):
        SourceRecord.model_validate({**_source().model_dump(), "verified": "true"})
    definition = _definition().model_copy(
        update={"sources": (_source().model_copy(update={"verified": False}),)}
    )

    with pytest.raises(CatalogCompileError, match="unverified_source_reference") as caught:
        compile_catalog(definition)

    assert caught.value.code == "unverified_source_reference"
    assert caught.value.path == "algorithms[0].fact_source_refs[0]"


def test_published_digest_scope_is_explicit_and_well_formed() -> None:
    with pytest.raises(CatalogCompileError, match="digest_scope_mismatch") as caught:
        compile_catalog(
            _definition(),
            content_sha256=_DIGEST,
            digest_scope=DigestScope.CANONICAL_DEFINITION,
        )
    assert caught.value.code == "digest_scope_mismatch"

    with pytest.raises(CatalogCompileError, match="invalid_published_digest") as caught:
        compile_catalog(_definition(), content_sha256="not-a-sha256")
    assert caught.value.code == "invalid_published_digest"


def test_algorithm_facts_require_provenance() -> None:
    with pytest.raises(ValidationError, match="facts require at least one source reference"):
        AlgorithmSpec(
            id="unproven",
            name="Unproven",
            facts=AlgorithmFacts(primitive=CryptoPrimitive.UNKNOWN),
        )


def test_rating_verdict_must_match_its_axis() -> None:
    with pytest.raises(ValidationError, match="verdict is invalid for the rating axis"):
        Rating(
            axis=RatingAxis.QUANTUM,
            verdict=RatingVerdict.CLASSICALLY_WEAK,
            posture_id="crypto.invalid",
            reason_codes=("invalid_axis",),
            source_refs=(_source_ref(),),
        )


def test_one_owner_cannot_publish_two_ratings_on_the_same_axis() -> None:
    rating = _definition().algorithms[0].ratings[0]

    with pytest.raises(ValidationError, match="rating axes must be unique"):
        AlgorithmSpec(
            id="duplicate-rating-axis",
            name="Duplicate rating axis",
            ratings=(rating, rating),
        )


def test_protocol_component_roles_are_unique() -> None:
    use = AlgorithmUse(role=ComponentRole.KEY_ESTABLISHMENT, algorithm_id="x25519")

    with pytest.raises(ValidationError, match="algorithm roles must be unique"):
        ProtocolEntry(
            source_refs=(_source_ref(),),
            id="tls.duplicate-role",
            protocol=Protocol.TLS,
            kind=EntryKind.KEY_EXCHANGE,
            identifiers=(Identifier(namespace="tls-group", value="duplicate"),),
            algorithms=(use, use),
        )

    rating = _definition().algorithms[0].ratings[0]
    with pytest.raises(ValidationError, match="rating axes must be unique"):
        ProtocolEntry(
            source_refs=(_source_ref(),),
            id="tls.duplicate-rating-axis",
            protocol=Protocol.TLS,
            kind=EntryKind.KEY_EXCHANGE,
            identifiers=(Identifier(namespace="tls-group", value="duplicate"),),
            algorithms=(use,),
            ratings=(rating, rating),
        )


@pytest.mark.parametrize(
    ("mutator", "code"),
    [
        (
            lambda definition: definition.model_copy(
                update={"algorithms": (*definition.algorithms, definition.algorithms[0])}
            ),
            "duplicate_algorithm_id",
        ),
        (
            lambda definition: definition.model_copy(
                update={
                    "algorithms": (
                        *definition.algorithms,
                        definition.algorithms[0].model_copy(update={"id": "duplicate-alias"}),
                    )
                }
            ),
            "duplicate_algorithm_identifier",
        ),
        (
            lambda definition: definition.model_copy(
                update={
                    "algorithms": (
                        definition.algorithms[0].model_copy(
                            update={
                                "fact_source_refs": (
                                    SourceRef(source_id="source.missing", locator="claim"),
                                )
                            }
                        ),
                        *definition.algorithms[1:],
                    )
                }
            ),
            "unresolved_source_reference",
        ),
        (
            lambda definition: definition.model_copy(
                update={
                    "protocol_entries": (
                        *definition.protocol_entries,
                        definition.protocol_entries[0].model_copy(
                            update={"id": "tls.duplicate-alias"}
                        ),
                    )
                }
            ),
            "duplicate_protocol_identifier",
        ),
        (
            lambda definition: definition.model_copy(
                update={
                    "protocol_entries": (
                        definition.protocol_entries[0].model_copy(
                            update={
                                "algorithms": (
                                    AlgorithmUse(
                                        role=ComponentRole.POST_QUANTUM_COMPONENT,
                                        algorithm_id="missing",
                                    ),
                                )
                            }
                        ),
                    )
                }
            ),
            "unresolved_algorithm_reference",
        ),
    ],
)
def test_compiler_rejects_ambiguous_or_unresolved_graphs(
    mutator: Callable[[CatalogDefinition], CatalogDefinition],
    code: str,
) -> None:
    changed = mutator(_definition())

    with pytest.raises(CatalogCompileError) as caught:
        compile_catalog(changed)

    assert caught.value.code == code
    assert caught.value.path


def test_compiler_rejects_conflicting_case_policy_within_a_namespace() -> None:
    definition = _definition()
    conflicting = definition.protocol_entries[0].model_copy(
        update={
            "id": "tls.case-conflict",
            "identifiers": (
                Identifier(
                    namespace="openssl-group",
                    value="OtherGroup",
                    case_sensitive=True,
                ),
            ),
        }
    )
    changed = definition.model_copy(
        update={"protocol_entries": (*definition.protocol_entries, conflicting)}
    )

    with pytest.raises(CatalogCompileError) as caught:
        compile_catalog(changed)

    assert caught.value.code == "identifier_case_policy_conflict"


@pytest.mark.parametrize(
    ("kind", "role", "code"),
    [
        (EntryKind.KEY_EXCHANGE, ComponentRole.EXCHANGE_HASH, "invalid_exchange_hash"),
        (EntryKind.SIGNATURE, ComponentRole.AUTHENTICATION, "invalid_signature"),
    ],
)
def test_role_rejects_a_valid_kem_reference(
    kind: EntryKind, role: ComponentRole, code: str
) -> None:
    definition = _definition()
    use = AlgorithmUse(role=role, algorithm_id="ml-kem-768")
    entry = definition.protocol_entries[0].model_copy(update={"kind": kind, "algorithms": (use,)})
    with pytest.raises(CatalogCompileError) as caught:
        compile_catalog(definition.model_copy(update={"protocol_entries": (entry,)}))
    assert caught.value.code == code


def test_missing_dane_assignment_cannot_validate_a_digest(monkeypatch: pytest.MonkeyPatch) -> None:
    catalog = compile_catalog(_definition())
    monkeypatch.setattr("qureddy.core.crypto_catalog.builtin.builtin_catalog", lambda: catalog)
    with pytest.raises(ValidationError, match="Unknown TLSA digest"):
        TLSAAssociation(usage=3, selector=1, matching_type=1, association_digest="ab" * 32)


def test_packaged_ssh_and_tls_share_components_with_protocol_specific_roles() -> None:
    catalog = builtin_catalog()
    name = "mlkem1024nistp384-sha384"
    ssh = dict(catalog.resolve_components(Protocol.SSH, "iana-ssh.kex", name))
    tls = dict(catalog.resolve_components(Protocol.TLS, "iana-tls.supported-group", "4589"))
    assert ssh.pop(ComponentRole.EXCHANGE_HASH).name == "SHA-384"
    assert len(tls) == 2
    assert ssh.keys() == tls.keys()
    assert all(ssh[role] is tls[role] for role in tls)
    assert catalog.resolve_components(Protocol.SSH, "iana-ssh.kex", name.upper()) == ()
    assert catalog.resolve_components(Protocol.TLS, "iana-ssh.kex", name) == ()


def test_signature_namespaces_share_the_certificate_algorithm() -> None:
    catalog = builtin_catalog()
    signature = catalog.resolve_algorithm("oid", "2.16.840.1.101.3.4.3.17")
    assert signature is not None
    assert signature.name == "ML-DSA-44"
    for protocol, namespace, value in (
        (Protocol.TLS, "iana-tls.signature-scheme", "0x0904"),
        (Protocol.JOSE, "iana-jose.alg", "ML-DSA-44"),
        (Protocol.COSE, "iana-cose.alg", "-48"),
    ):
        pair = catalog.resolve_components(protocol, namespace, value)
        assert pair == ((ComponentRole.AUTHENTICATION, signature),)
        assert pair is catalog.resolve_components(protocol, namespace, value)
    assert catalog.resolve_components(Protocol.JOSE, "iana-jose.alg", "ml-dsa-44") == ()
    assert catalog.resolve_components(Protocol.COSE, "iana-cose.alg", "-46") == ()
    assert (
        catalog.resolve_components(Protocol.TLS, "iana-tls.signature-scheme", "0x091A")[0][1].name
        == "SLH-DSA-SHAKE-192f"
    )


def test_nist_guidance_keeps_key_exchange_and_signature_uses_separate() -> None:
    """Group 36 selects one KEM. The SHA-1 key alone leaves the operation open."""
    catalog = builtin_catalog()
    ((_, kem),) = catalog.resolve_components(Protocol.IKE, "iana-ikev2.ke", "36")
    record = catalog.nist_for(kem)
    assert record is not None
    assert record.quantum_vulnerable is False
    assert record.specified_in == ("fips203",)
    assert catalog.guidance_for(kem, "key-establish")[0].timeline[0].status == "acceptable"
    assert catalog.guidance_for(kem, "sign") == ()
    with pytest.raises(ValueError, match="different catalog snapshot"):
        catalog.nist_for(kem.model_copy())
    sha = catalog.algorithms_by_id["sha-1"]
    assert catalog.guidance_for(sha, "sign")[0].timeline[0].status == "disallowed"
    assert catalog.guidance_for(sha, "verify")[0].timeline[0].status == "legacy-use"
    assert catalog.guidance_for(sha, "apply")[0].timeline[1].from_date == date(2031, 1, 1)
    assert catalog.nist_for(catalog.algorithms_by_id["rsaencryption"]) is None
    assert catalog.guidance_for(catalog.algorithms_by_id["x25519"], "key-establish") == ()
    ((_, ecdh),) = catalog.resolve_components(Protocol.IKE, "iana-ikev2.ke", "19")
    (rule,) = catalog.guidance_for(ecdh, "ke-initiate")
    assert rule.parameters is not None
    assert "P-256" in rule.parameters.curve


def _vendor_id(identifier: str, value: str) -> VendorId:
    return VendorId(
        id=identifier,
        value=value,
        vendor="Fixture",
        capability="Fixture capability",
        sent_by="either",
        source_refs=(_source_ref(),),
    )


@pytest.mark.parametrize(
    ("rows", "code"),
    [
        ((("a.one", "aabbccdd"), ("a.one", "11223344")), "duplicate_vendor_id"),
        ((("a.one", "aabbccdd"), ("a.two", "aabbccdd")), "ambiguous_vendor_id_value"),
        ((("a.long", "aabbccddee"), ("a.short", "aabbccdd")), "ambiguous_vendor_id_value"),
        (
            (("a.long", "aabbccddee"), ("a.mid", "aabbccddaa"), ("a.short", "aabbccdd")),
            "ambiguous_vendor_id_value",
        ),
    ],
)
def test_a_definition_rejects_vendor_ids_that_could_name_one_body_twice(
    rows: tuple[tuple[str, str], ...], code: str
) -> None:
    fields = dict(_definition())
    fields["ike_vendor_ids"] = tuple(_vendor_id(*row) for row in rows)

    with pytest.raises(ValidationError, match=code):
        CatalogDefinition(**fields)


def test_a_prefix_free_vendor_id_set_resolves_each_body_to_one_entry() -> None:
    fields = dict(_definition())
    fields["ike_vendor_ids"] = (_vendor_id("a.one", "aabbccdd"), _vendor_id("a.two", "aabbccee"))

    snapshot = compile_catalog(CatalogDefinition(**fields))

    assert [snapshot.resolve_vendor_id(body).id for body in ("AABBCCDD0100", "aabbccee")] == [
        "a.one",
        "a.two",
    ]
    assert snapshot.resolve_vendor_id("aabbcc") is None


def test_the_packaged_vendor_id_set_is_prefix_free() -> None:
    """CatalogDefinition validated the packaged rows when the catalog loaded."""
    assert builtin_catalog().resolve_vendor_id("1d6e178f6c2c0be284985465450fe9d4") is not None


def test_a_definition_without_vendor_ids_keeps_its_earlier_canonical_digest() -> None:
    """Digest of this fixture on main at b97e1e46, before ike_vendor_ids existed."""
    receipt = compile_catalog(_definition()).receipt

    assert receipt.sha256 == ("5641a65177a789b7be53ae90bcfed9b8d71a8c8ee7751667197457eb845f4341")
