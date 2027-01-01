# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Verify that each TLS score is supported by the observations in its scan."""

from __future__ import annotations

import pytest

from qureddy.core.certificate import ChainPosition
from qureddy.core.ids import canonicalize_scan_result
from qureddy.core.models import FailureCategory, ObservationType, ScanResult
from qureddy.core.quscore import QuScoreResult, ScoreCategory, calculate_quscore
from qureddy.core.vocabulary import ProbeRole
from tests.test_quscore_bugs import _tls_scan


def test_unavailable_leaf_cannot_inherit_handshake_signature() -> None:
    """An unavailable signature, CA or later chain entry cannot identify a leaf."""
    session, leaf, *_ = _tls_scan().evidence
    cert = leaf.certificate
    assert cert is not None
    second = ChainPosition(wire_index=1, display_index=0, root_status="not_observed")
    for candidate in (
        leaf.model_copy(update={"observation_type": ObservationType.NOT_TESTABLE}),
        leaf.model_copy(update={"certificate": None}),
        leaf.model_copy(update={"certificate": cert.model_copy(update={"is_ca": True})}),
        leaf.model_copy(update={"certificate": cert.model_copy(update={"chain": second})}),
        leaf.model_copy(update={"certificate": cert.model_copy(update={"usage_readable": False})}),
    ):
        result = calculate_quscore([session, candidate])
        assert result is not None
        assert (result.certificate_algorithm, result.rating, result.score) == (None, None, 730)
        assert all(f.category != ScoreCategory.CERTIFICATE for f in result.factors)


def test_pure_kem_without_a_leaf_does_not_claim_hybrid_support() -> None:
    session, _, *checks = _tls_scan().evidence
    score = calculate_quscore([session, *checks])
    assert score is not None
    assert score.pq_groups_accepted == ("ML-KEM-1024",)
    assert (score.score, score.status, score.rating) == (730, "provisional", None)
    assert "hybrid" not in score.rating_description.lower()


def test_canonical_score_sources_resolve_to_the_final_evidence() -> None:
    scan = _tls_scan()
    canonical = canonicalize_scan_result(scan)
    score = canonical.summary.quscore
    assert isinstance(score, QuScoreResult)
    assert score.path_source == canonical.evidence[0].id != scan.evidence[0].id
    issuer = [f for f in score.factors if f.category == ScoreCategory.CERTIFICATE]
    assert [(f.source, f.points) for f in issuer] == [(canonical.evidence[1].id, 90)]
    assert canonical.evidence[1].id != scan.evidence[1].id
    assert canonicalize_scan_result(canonical).summary.quscore == score


@pytest.mark.parametrize("index", [0, 1, 2])
def test_mixed_asset_ids_cannot_bind_a_score(index: int) -> None:
    """All transport, certificate and protocol checks must belong to one endpoint."""
    rows = list(_tls_scan().evidence)
    rows[index] = rows[index].model_copy(update={"asset_id": "other"})
    assert calculate_quscore(rows) is None


@pytest.mark.parametrize(
    "field", ["handshake_signature", "public_key_algorithm", "signature_algorithm"]
)
def test_grade_checks_signatures_independently(field: str) -> None:
    session, leaf, *checks = _tls_scan().evidence
    if field == "handshake_signature":
        session = session.model_copy(update={field: "ML-DSA-65"})
    else:
        assert leaf.certificate is not None
        cert = leaf.certificate.model_copy(update={field: "ML-DSA-65"})
        leaf = leaf.model_copy(update={"certificate": cert})
    score = calculate_quscore([session, leaf, *checks])
    assert score is not None
    assert score.raw_score == (795 if field == "signature_algorithm" else 820)
    assert (score.score, score.rating, score.status) == (749, "B+", "limited")
    assert "ML-DSA-87" in score.rating_description


def test_partial_sessions_cannot_combine_into_an_a_plus() -> None:
    """All three transport contributions come from the single selected session."""
    weaker_group = _tls_scan(group="MLKEM768").evidence[0].model_copy(update={"id": "group768"})
    other = _tls_scan(suite="TLS_AES_128_GCM_SHA256")
    rows = [weaker_group, *other.evidence]
    score = calculate_quscore(rows)
    assert score is not None
    assert score == calculate_quscore(rows[::-1])
    assert (score.raw_score, score.score, score.rating) == (785, 785, "A")
    assert [f.source for f in score.factors] == ["session", "session", "session", "leaf"]


@pytest.mark.parametrize(
    "state",
    [ObservationType.NOT_TESTABLE, ObservationType.OFFERED, ObservationType.NEGOTIATED, None],
)
def test_protocol_gaps_block_the_maximum_grade(state: ObservationType | None) -> None:
    rows = list(_tls_scan().evidence)
    last = rows.pop()
    if state:
        rows.append(last.model_copy(update={"observation_type": state}))
    score = calculate_quscore(rows)
    assert score is not None
    assert (score.raw_score, score.score, score.rating) == (820, 799, "A")
    assert "1.2" in score.rating_description


def test_untraceable_or_conflicting_rejection_blocks_a_plus() -> None:
    rows = _tls_scan().evidence
    offered = rows[-1].model_copy(
        update={"id": "other", "observation_type": ObservationType.OFFERED}
    )
    for observations in (
        [*rows[:-1], rows[-1].model_copy(update={"id": ""})],
        [*rows, offered],
    ):
        score = calculate_quscore(observations)
        assert score is not None
        assert (score.raw_score, score.score) == (820, 799)


def test_group_inventory_and_points_ignore_duplicates_and_probe_order() -> None:
    low = _tls_scan(group="MLKEM768").evidence[0].model_copy(update={"id": "group768"})
    rows = [low, *_tls_scan().evidence]
    score = calculate_quscore(rows)
    assert score is not None
    assert score == calculate_quscore(rows[::-1]) == calculate_quscore([*rows, low])
    assert score.pq_groups_accepted == ("ML-KEM-1024", "ML-KEM-768")
    assert (score.factors[0].factor, score.factors[0].source, score.factors[0].points) == (
        "ML-KEM-1024",
        "session",
        180,
    )


def test_primary_session_wins_over_higher_scoring_alternate() -> None:
    primary = (
        _tls_scan(group="X25519MLKEM768")
        .evidence[0]
        .model_copy(update={"id": "aaa", "probe_role": ProbeRole.HYBRID_READINESS})
    )
    alternate = _tls_scan().evidence[0].model_copy(update={"id": "zzz"})
    score = calculate_quscore([primary, alternate])
    assert score is not None
    assert score == calculate_quscore([alternate, primary])
    assert (score.path_source, score.scope, score.factors[0].points) == ("aaa", "session", 125)


def test_offer_failed_or_unconfirmed_proposal_cannot_supply_kex_credit() -> None:
    session = _tls_scan().evidence[0]
    for change in (
        {"observation_type": ObservationType.OFFERED},
        {"negotiated_group": None, "expected_group": "MLKEM1024"},
        {"failure_category": FailureCategory.PARSE_NO_GROUP},
        {"negotiated_group": "future-MLKEM1024"},
    ):
        assert calculate_quscore([session.model_copy(update=change)]) is None


@pytest.mark.parametrize(("field", "invented"), [("points", 250), ("source", "another-probe")])
def test_endpoint_replay_rejects_invented_credit(field: str, invented: int | str) -> None:
    scan = _tls_scan()
    payload = scan.model_dump(mode="json")
    assert ScanResult.model_validate(payload).summary.quscore == scan.summary.quscore
    payload["summary"]["quscore"]["factors"][0][field] = invented
    with pytest.raises(ValueError, match="TLS assessment differs"):
        ScanResult.model_validate(payload)
