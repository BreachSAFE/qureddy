# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Exercise the distinction between a local helper gap and a remote TLS rejection."""

from __future__ import annotations

import pytest

from qureddy.core.quscore import calculate_quscore

type Row = dict[str, object]


def _scan() -> list[Row]:
    """Model the PostgreSQL lab where only the modern OpenSSL runtime supports STARTTLS."""
    endpoint: Row = {
        "asset_id": "pg",
        "runtime": "openssl/3.5.10",
        "protocol_identifiers": [{"namespace": "starttls", "value": "postgres"}],
    }
    handshake: Row = {
        **endpoint,
        "id": "session",
        "evidence_type": "tls.negotiation",
        "observation_type": "negotiated",
        "protocol_version": "TLSv1.3",
        "negotiated_group": "MLKEM1024",
        "cipher_suite": "TLS_AES_256_GCM_SHA384",
        "handshake_signature": "ML-DSA-87",
    }
    leaf: Row = {
        **endpoint,
        "id": "leaf",
        "evidence_type": "tls.cert.signature",
        "observation_type": "observed",
        "certificate": {
            "certificate_role": "leaf",
            "signature_algorithm": "ML-DSA-87",
            "public_key_algorithm": "ML-DSA-87",
        },
    }
    sweep = {**endpoint, "evidence_type": "tls.legacy.protocol"}
    checks = [
        {**sweep, "id": v, "protocol_version": v, "observation_type": "not_offered"}
        for v in ("TLSv1", "TLSv1.1", "TLSv1.2")
    ]
    helper: Row = {
        **sweep,
        "id": "gap",
        "observation_type": "not_testable",
        "source": "qureddy.scanners.tls._legacy_findings",
        "runtime": "openssl-legacy/1.0.2u",
        "notes": ["starttls:postgres — starttls_unsupported_by_runtime"],
    }
    return [handshake, leaf, *checks, helper]


def test_primary_rejections_complete_the_sweep_despite_unsupported_upgrade() -> None:
    """The optional helper cannot add cipher observations for three rejected protocols."""
    rows = _scan()
    score = calculate_quscore(rows)
    assert (score.clean_legacy_bonus, score.score, score.rating) == (30, 850, "A+")
    assert score == calculate_quscore(rows[::-1]) == calculate_quscore(rows[:-1])


@pytest.mark.parametrize(
    ("group", "expected"),
    [("X25519", 710), ("X25519MLKEM768", 795), ("MLKEM1024", 850)],
)
def test_legacy_coverage_is_independent_of_exchange(group: str, expected: int) -> None:
    """The same measured coverage contributes the same 30 points to each configuration."""
    rows = _scan()
    rows[0]["negotiated_group"] = group
    result = calculate_quscore(rows)
    assert result.score == 300 + sum(f.points for f in result.factors) == expected


@pytest.mark.parametrize(
    "change",
    [
        {"id": ""},
        {"asset_id": "other"},
        {"runtime": "openssl/3.5.10"},
        {"source": "other"},
        {"observation_type": "unknown"},
        {"observation_type": "not_offered"},
        {"probe_result": {"failure_category": "timeout"}},
        {"protocol_version": "TLSv1.2"},
        {"failure_category": "timeout"},
        {"notes": ["runtime — runtime_unavailable"]},
        {"notes": ["runtime — skipped_by_request"]},
        {"notes": ["starttls:ldap — starttls_unsupported_by_runtime"]},
        {"notes": ["starttls:postgres — xmpphost_unsupported_by_runtime"]},
        {"notes": []},
        {"protocol_identifiers": []},
    ],
)
def test_unrelated_gap_cannot_be_waived(change: Row) -> None:
    """Only one exact, attributable capability marker can describe a redundant helper."""
    rows = _scan()
    rows[-1].update(change)
    result = calculate_quscore(rows)
    assert result.clean_legacy_bonus == 0
    assert result.score < 800


@pytest.mark.parametrize(
    "change",
    [
        None,
        {"id": ""},
        {"id": "TLSv1"},
        {"asset_id": "other"},
        {"protocol_identifiers": []},
        {"runtime": "openssl/3.5.8"},
        {"runtime": "openssl-legacy/1.0.2u"},
        {"failure_category": "timeout"},
        {"probe_result": {"failure_category": "timeout"}},
        {"observation_type": "not_testable"},
        {"observation_type": "offered"},
        {"observation_type": "unknown"},
    ],
)
def test_incomplete_primary_sweep_withholds_both_credits(change: Row | None) -> None:
    """Each legacy version needs its own rejection from the runtime that negotiated TLS."""
    rows = _scan()
    if change is None:
        rows.pop(-2)
    else:
        rows[-2].update(change)
    result = calculate_quscore(rows)
    assert result.clean_legacy_bonus == 0
    assert result.score < 800


@pytest.mark.parametrize("state", ["negotiated", "offered", "observed"])
def test_conflicting_observation_blocks_the_exception(state: str) -> None:
    """An older handshake or suite overrides the otherwise complete negative evidence."""
    rows = _scan()
    rows.append(rows[0] | {"id": "other", "protocol_version": "TLSv1.2", "observation_type": state})
    result = calculate_quscore(rows)
    assert result.clean_legacy_bonus == 0
    assert result.score < 800


@pytest.mark.parametrize(
    "change",
    [
        {"id": ""},
        {"runtime": "openssl/3.5.8"},
        {"asset_id": "other"},
        {"protocol_identifiers": [{"namespace": "starttls", "value": "ldap"}]},
        {"observation_type": "offered"},
    ],
)
def test_primary_handshake_must_match_the_sweep(change: Row) -> None:
    """Unrelated service or runtime evidence cannot turn a local skip into a conclusive sweep."""
    rows = _scan()
    rows[0].update(change)
    result = calculate_quscore(rows)
    assert result.clean_legacy_bonus == 0
    assert result.score < 800


def test_additional_timeout_blocks_the_helper_exception() -> None:
    """A timeout after three completed checks remains unresolved even with the helper gap."""
    rows = _scan()
    rows.append(rows[-2] | {"id": "retry", "observation_type": "not_testable"})
    result = calculate_quscore(rows)
    assert result.clean_legacy_bonus == 0
    assert result.score < 800
