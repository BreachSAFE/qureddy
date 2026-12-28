# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Verify that each TLS score is supported by the observations in its scan."""

from __future__ import annotations

import pytest

from qureddy.core.certificate import CertificateDetails
from qureddy.core.ids import canonicalize_scan_result
from qureddy.core.models import Evidence, ObservationType, ScanResult
from qureddy.core.quscore import QuScoreResult, ScoreCategory, calculate_quscore
from qureddy.scanners.common.posture import build_scan_summary
from tests.output_fixture import _build_result


def _session() -> dict[str, object]:
    """Reproduce the fields of the MLKEM1024-only OpenSSL loopback handshake."""
    return {
        "id": "negotiation",
        "asset_id": "endpoint",
        "evidence_type": "tls.negotiation",
        "observation_type": "negotiated",
        "protocol_version": "TLSv1.3",
        "negotiated_group": "MLKEM1024",
        "cipher_suite": "TLS_AES_256_GCM_SHA384",
        "handshake_signature": "ML-DSA-87",
    }


def _certificate() -> dict[str, object]:
    """Project only the public fields used for identifying the observed leaf."""
    return {
        "id": "leaf",
        "asset_id": "endpoint",
        "evidence_type": "tls.cert.signature",
        "observation_type": "observed",
        "certificate": {
            "signature_algorithm": "ML-DSA-87",
            "public_key_algorithm": "ML-DSA-87",
            "certificate_role": "leaf",
        },
    }


@pytest.mark.parametrize(
    "row",
    [
        {"evidence_type": "tls.cert.signature", "observation_type": "not_testable"},
        {**_certificate(), "observation_type": "not_testable"},
        {**_certificate(), "asset_id": "other"},
        {**_certificate(), "certificate": {"certificate_role": "leaf"}},
        {
            **_certificate(),
            "certificate": {"signature_algorithm": "ML-DSA-87", "certificate_role": "ca"},
        },
        {
            **_certificate(),
            "certificate": {"signature_algorithm": "ML-DSA-87", "chain": {"wire_index": 1}},
        },
    ],
)
def test_unavailable_leaf_cannot_inherit_handshake_signature(row: dict[str, object]) -> None:
    """A handshake, unrelated certificate or intermediate cannot establish a leaf signature."""
    result = calculate_quscore([_session(), row])
    assert result.certificate_algorithm is None
    assert result.certificate_points == 0
    assert result.score == 760
    factor = next(f for f in result.factors if f.category == ScoreCategory.CERTIFICATE)
    assert factor.points == 0
    assert "unavailable" in factor.factor


def test_pure_kem_without_a_leaf_does_not_claim_hybrid_support() -> None:
    """A pure ML-KEM negotiation can reach A without a hybrid session."""
    unavailable = {"evidence_type": "tls.cert.signature", "observation_type": "not_testable"}
    result = calculate_quscore([_session(), unavailable, *_coverage()])
    assert result.pq_groups_accepted == ["ML-KEM-1024"]
    assert (result.score, result.rating) == (760, "A")
    assert "hybrid" not in result.rating_description.lower()


def test_certificate_credit_tracks_observed_issuer_signature() -> None:
    """The handshake signature and subject key may differ from the issuer signature."""
    row = _certificate()
    row["certificate"] = {
        "signature_algorithm": "ML-DSA-65",
        "public_key_algorithm": "ML-DSA-87",
        "chain": {"wire_index": 0},
    }
    result = calculate_quscore([_session(), row])
    assert result.certificate_algorithm == "ML-DSA-65"
    assert result.certificate_points == 65
    factor = next(f for f in result.factors if f.category == ScoreCategory.CERTIFICATE)
    assert factor.source == "leaf"


def test_canonical_score_sources_resolve_to_the_final_evidence() -> None:
    """Canonicalizing temporary collector IDs must preserve factor provenance."""
    scan = _build_result()
    certificate = CertificateDetails(
        subject="CN=localhost",
        issuer="CN=localhost",
        not_valid_before="2026-12-20T20:34:06+00:00",
        not_valid_after="2026-12-21T20:34:06+00:00",
        serial_number="01",
        signature_algorithm="ML-DSA-87",
        public_key_algorithm="ML-DSA-87",
        is_self_signed=True,
        is_post_quantum_signature=True,
        certificate_role="leaf",
    )
    leaf = Evidence(
        id="temporary",
        asset_id=scan.assets[0].id,
        evidence_type="tls.cert.signature",
        observation_type=ObservationType.OBSERVED,
        source="test",
        algorithm=certificate.signature_algorithm,
        certificate=certificate,
    )
    rows = (*scan.evidence, leaf)
    summary = build_scan_summary(scan.target, [], list(rows), None, protocol="tls")
    result = canonicalize_scan_result(
        scan.model_copy(update={"evidence": rows, "summary": summary})
    )
    score = result.summary.quscore
    assert isinstance(score, QuScoreResult)
    assert score.certificate_points == 90
    factor = next(f for f in score.factors if f.category == ScoreCategory.CERTIFICATE)
    assert factor.source == result.evidence[-1].id != leaf.id
    assert canonicalize_scan_result(result).summary.quscore == score


def test_mixed_asset_ids_cannot_bind_a_leaf() -> None:
    """A captured certificate belongs to only one endpoint."""
    other = {**_session(), "asset_id": "other"}
    result = calculate_quscore([_session(), _certificate(), other])
    assert result.certificate_points == 0


def _coverage() -> list[dict[str, object]]:
    """Reproduce a completed legacy protocol sweep on the same endpoint."""
    return [
        {
            "id": f"rejection-{version}",
            "asset_id": "endpoint",
            "evidence_type": "tls.legacy.protocol",
            "protocol_version": version,
            "observation_type": "not_offered",
        }
        for version in ("TLSv1", "TLSv1.1", "TLSv1.2")
    ]


@pytest.mark.parametrize(
    ("override", "raw"),
    [
        ({"negotiated_group": "MLKEM768"}, 800),
        ({"negotiated_group": "SecP384r1MLKEM1024"}, 845),
        ({"cipher_suite": "TLS_AES_128_GCM_SHA256"}, 815),
        ({"handshake_signature": "ML-DSA-65"}, 850),
        ({"handshake_signature": ""}, 850),
    ],
)
def test_top_grade_requires_one_complete_negotiation(override: dict[str, object], raw: int) -> None:
    """Independent pillar maxima can reach 800 without a qualifying TLS session."""
    result = calculate_quscore([_session() | override, _certificate(), *_coverage()])
    assert result.raw_score == raw
    assert result.score == 799
    assert result.rating.value == "A"
    assert result.factors[-1].points == 0
    assert "one TLS 1.3" in result.factors[-1].factor
    assert result.raw_score == 300 + sum(f.points for f in result.factors)
    assert type(result).model_validate_json(result.model_dump_json()).score == 799


def test_partial_sessions_cannot_combine_into_an_a_plus() -> None:
    """The required group and suite must appear on the same negotiated handshake."""
    weaker_kem = _session() | {"negotiated_group": "MLKEM768"}
    weaker_cipher = _session() | {"cipher_suite": "TLS_AES_128_GCM_SHA256"}
    result = calculate_quscore([weaker_kem, weaker_cipher, _certificate(), *_coverage()])
    assert result.raw_score == 850
    assert result.score == 799


@pytest.mark.parametrize("field", ["public_key_algorithm", "signature_algorithm"])
def test_top_grade_checks_leaf_key_and_signature_independently(field: str) -> None:
    """Either a different subject key or a different issuer signature blocks A+."""
    details = {
        "certificate_role": "leaf",
        "public_key_algorithm": "ML-DSA-87",
        "signature_algorithm": "ML-DSA-87",
    }
    details[field] = "ML-DSA-65"
    result = calculate_quscore(
        [_session(), _certificate() | {"certificate": details}, *_coverage()]
    )
    assert result.score == 799
    assert "leaf" in result.factors[-1].factor


@pytest.mark.parametrize("state", ["not_testable", "offered", "negotiated", None])
def test_protocol_gaps_block_the_maximum_grade(state: str | None) -> None:
    """Inconclusive or positive coverage cannot establish TLS 1.3 exclusivity."""
    versions = _coverage()
    if state is None:
        versions.pop()
    else:
        versions[-1]["observation_type"] = state
    result = calculate_quscore([_session(), _certificate(), *versions])
    assert result.score == 799
    assert "TLS 1.2" in result.factors[-1].factor


def test_untraceable_protocol_rejection_blocks_a_plus() -> None:
    """A negative observation without an evidence ID cannot support the top grade."""
    versions = _coverage()
    del versions[-1]["id"]
    result = calculate_quscore([_session(), _certificate(), *versions])
    assert (result.raw_score, result.score) == (850, 799)


def test_conflicting_legacy_probes_block_a_plus() -> None:
    """One confirmed TLS 1.2 offer overrides a negative from another runtime."""
    offered = _coverage()[-1] | {"observation_type": "offered"}
    result = calculate_quscore([_session(), _certificate(), *_coverage(), offered])
    assert result.score == 799


def test_complete_negotiation_with_observed_leaf_and_protocol_coverage() -> None:
    """One qualifying session, matching leaf and completed probes retain 850."""
    result = calculate_quscore([_session(), _certificate(), *_coverage()])
    assert result.raw_score == 850
    assert result.score == 850
    assert result.rating.value == "A+"
    assert result.raw_score == 300 + sum(f.points for f in result.factors)


def test_protocol_coverage_is_specific_to_the_endpoint() -> None:
    """A different endpoint's legacy rejection cannot complete this endpoint's sweep."""
    versions = _coverage()
    versions[0]["asset_id"] = "other"
    assert calculate_quscore([_session(), _certificate(), *versions]).score == 799


def test_negotiated_legacy_version_blocks_a_plus_even_after_a_negative_sweep() -> None:
    """A conflicting session establishes that an older version is available."""
    legacy = _session() | {"protocol_version": "TLSv1.2", "negotiated_group": "X25519"}
    result = calculate_quscore([_session(), legacy, _certificate(), *_coverage()])
    assert result.score == 799


def test_group_inventory_and_points_ignore_duplicates_and_probe_order() -> None:
    """The winning group carries its actual points and evidence ID in every order."""
    low = _session() | {"id": "group768", "negotiated_group": "MLKEM768"}
    high = _session() | {"id": "group1024"}
    rows = [low, high, _certificate(), *_coverage()]
    result = calculate_quscore(rows)
    assert result.pq_groups_accepted == ["ML-KEM-1024", "ML-KEM-768"]
    assert result.factors[0].factor == "ML-KEM-1024"
    assert result.factors[0].source == "group1024"
    assert result.factors[0].points == result.pq_kex_points == 180
    assert result == calculate_quscore(rows[::-1])
    assert result == calculate_quscore([high, *rows, low])


def test_offer_cannot_be_listed_as_an_accepted_group() -> None:
    """A group offer receives discounted credit with an explicit attribution."""
    offer = _session() | {"observation_type": "offered", "id": "offered"}
    result = calculate_quscore([offer])
    assert result.pq_groups_accepted == []
    assert result.pq_kex_points == 144
    assert result.factors[0].factor == "ML-KEM-1024 (offered)"
    assert result.factors[0].source == "offered"


def test_failed_or_unconfirmed_proposal_cannot_supply_kex_credit() -> None:
    """The requested group cannot substitute for a missing negotiated value."""
    missing = _session() | {"negotiated_group": None, "expected_group": "MLKEM1024"}
    failed = _session() | {"failure_category": "parse_no_group"}
    result = calculate_quscore([missing, failed])
    assert result.pq_groups_accepted == []
    assert result.pq_kex_points == 0


def test_unscored_group_is_preserved_without_substring_credit() -> None:
    """A new group with a familiar suffix cannot impersonate a scored group."""
    row = _session() | {"negotiated_group": "future-MLKEM1024"}
    result = calculate_quscore([row])
    assert result.pq_groups_accepted == ["future-MLKEM1024"]
    assert result.pq_kex_points == 0


def test_targeted_probe_wins_even_when_temporary_ids_sort_differently() -> None:
    """A repeated group in the suite sweep cannot displace its dedicated probe."""
    targeted = _session() | {
        "id": "aaa",
        "expected_group": "MLKEM1024",
        "probe_role": "pure_pq_coverage",
    }
    suite = _session() | {"id": "zzz", "probe_role": "ciphersuite_coverage"}
    result = calculate_quscore([targeted, suite])
    assert result.factors[0].source == "aaa"
    assert result == calculate_quscore([suite, targeted])


def _measured_endpoint() -> ScanResult:
    result = _build_result()
    summary = build_scan_summary(result.target, [], list(result.evidence), None, protocol="tls")
    return result.model_copy(update={"summary": summary})


@pytest.mark.parametrize(
    "field", ["pq_kex_points", "legacy_penalty", "clean_legacy_bonus", "certificate_points"]
)
def test_endpoint_replay_rejects_invented_points(field: str) -> None:
    """An imported total must match the measured suite and supporting rows."""
    result = _measured_endpoint()
    payload = result.model_dump(mode="json")
    assert ScanResult.model_validate(payload).summary.quscore == result.summary.quscore
    payload["summary"]["quscore"][field] += 50
    with pytest.raises(ValueError, match="TLS assessment differs"):
        ScanResult.model_validate(payload)


def test_endpoint_replay_rejects_reassigned_credit() -> None:
    payload = _measured_endpoint().model_dump(mode="json")
    payload["summary"]["quscore"]["factors"][0]["source"] = "another-probe"
    with pytest.raises(ValueError, match="TLS assessment differs"):
        ScanResult.model_validate(payload)
