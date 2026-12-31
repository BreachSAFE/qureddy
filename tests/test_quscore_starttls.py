# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Exercise the distinction between a local helper gap and a remote TLS rejection."""

from __future__ import annotations

import pytest

from qureddy.core.models import Evidence, FailureCategory
from qureddy.core.probe_models import ProbeCommand, ProbeResult
from qureddy.core.quscore import calculate_quscore, legacy_versions_rejected
from tests.test_quscore_bugs import _tls_scan

type Row = dict[str, object]


def _scan(group: str = "MLKEM1024", level: int = 5) -> list[Evidence]:
    """Use the scored TLS control with a PostgreSQL upgrade on every probe."""
    rows = [
        Evidence.model_validate(
            row.model_dump()
            | {
                "runtime": "openssl/3.5.10",
                "protocol_identifiers": [{"namespace": "starttls", "value": "postgres"}],
            }
        )
        for row in _tls_scan(group=group).evidence
    ]
    rows[0] = rows[0].model_copy(update={"nist_quantum_security_level": level})
    rows.append(
        _changed(
            rows[-1],
            {
                "id": "gap",
                "observation_type": "not_testable",
                "source": "qureddy.scanners.tls._legacy_findings",
                "runtime": "openssl-legacy/1.0.2u",
                "protocol_version": None,
                "notes": ["starttls:postgres — starttls_unsupported_by_runtime"],
            },
        )
    )
    return rows


def _changed(row: Evidence, change: Row) -> Evidence:
    """Parse changes through the model so enum comparisons use the scanner's types."""
    return Evidence.model_validate(row.model_dump() | change)


def _failed_probe() -> ProbeResult:
    return ProbeResult(
        command=ProbeCommand(executable="openssl", args=("s_client",), timeout_seconds=1),
        return_code=1,
        stdout_sha256="0" * 64,
        stderr_sha256="0" * 64,
        duration_ms=1000,
        failure_category=FailureCategory.TARGET_CONNECT_FAILED,
    )


def _assert_incomplete(rows: list[Evidence]) -> None:
    """Incomplete evidence cannot qualify for A+ even when the subtotal exceeds 800."""
    assert not legacy_versions_rejected(rows[0], rows)
    result = calculate_quscore(rows)
    if (
        len({row.asset_id for row in rows}) > 1
        or not rows[0].id
        or rows[0].observation_type.value == "offered"
    ):
        assert result is None
    else:
        assert result is not None
        assert result.score < 800


def test_primary_rejections_complete_the_sweep_despite_unsupported_upgrade() -> None:
    """The optional helper cannot add cipher observations for three rejected protocols."""
    rows = _scan()
    assert legacy_versions_rejected(rows[0], rows)
    score = calculate_quscore(rows)
    assert score is not None
    assert (score.raw_score, score.score, score.rating) == (820, 820, "A+")
    assert score == calculate_quscore(rows[::-1]) == calculate_quscore(rows[:-1])


@pytest.mark.parametrize(
    ("group", "level", "expected"),
    [("X25519", 0, 680), ("X25519MLKEM768", 3, 765), ("MLKEM1024", 5, 820)],
)
def test_legacy_coverage_is_independent_of_exchange(group: str, level: int, expected: int) -> None:
    """A complete sweep permits the top grade without contributing extra points."""
    rows = _scan(group, level)
    assert legacy_versions_rejected(rows[0], rows)
    result = calculate_quscore(rows)
    assert result is not None
    assert result.score == 300 + sum(f.points for f in result.factors) == expected


@pytest.mark.parametrize(
    "change",
    [
        {"id": ""},
        {"asset_id": "other"},
        {"runtime": "openssl/3.5.10"},
        {"source": "other"},
        {"observation_type": "no_response"},
        {"observation_type": "not_offered"},
        {"probe_result": _failed_probe()},
        {"protocol_version": "TLSv1.2"},
        {"failure_category": "target_connect_failed"},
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
    rows[-1] = _changed(rows[-1], change)
    _assert_incomplete(rows)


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
        {"failure_category": "target_connect_failed"},
        {"probe_result": _failed_probe()},
        {"observation_type": "not_testable"},
        {"observation_type": "offered"},
        {"observation_type": "no_response"},
    ],
)
def test_incomplete_primary_sweep_blocks_top_grade(change: Row | None) -> None:
    """Each legacy version needs its own rejection from the runtime that negotiated TLS."""
    rows = _scan()
    if change is None:
        rows.pop(-2)
    else:
        rows[-2] = _changed(rows[-2], change)
    _assert_incomplete(rows)


@pytest.mark.parametrize("state", ["negotiated", "offered", "observed"])
def test_conflicting_observation_blocks_the_exception(state: str) -> None:
    """An older handshake or suite overrides the otherwise complete negative evidence."""
    rows = _scan()
    rows.append(
        _changed(rows[0], {"id": "other", "protocol_version": "TLSv1.2", "observation_type": state})
    )
    _assert_incomplete(rows)


@pytest.mark.parametrize(
    "change",
    [
        {"id": ""},
        {"runtime": "openssl/3.5.8"},
        {"asset_id": "other"},
        {"protocol_identifiers": [{"namespace": "starttls", "value": "ldap"}]},
        {"observation_type": "offered"},
        {"return_code": 1},
    ],
)
def test_primary_handshake_must_match_the_sweep(change: Row) -> None:
    """Unrelated service or runtime evidence cannot turn a local skip into a conclusive sweep."""
    rows = _scan()
    rows[0] = _changed(rows[0], change)
    _assert_incomplete(rows)


def test_additional_timeout_blocks_the_helper_exception() -> None:
    """A timeout after three completed checks remains unresolved even with the helper gap."""
    rows = _scan()
    rows.append(_changed(rows[-2], {"id": "retry", "observation_type": "not_testable"}))
    _assert_incomplete(rows)
