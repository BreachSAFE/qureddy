# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved DNS observations → domain-scoped evidence with offline publication scoring."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from qureddy.core.coverage import CoverageState
from qureddy.core.errors import TargetParseError
from qureddy.core.models import Readiness, ScanResult
from qureddy.scanners.dns.report import import_dns

_PROFILE = Path(__file__).parent / "fixtures/email/profiles/qureddy.test.json"
_DOMAIN = "qureddy.test"
_LIMIT = 4 * 1024 * 1024


def _records() -> list[dict[str, object]]:
    """Use the real snapshot without including the email-only STS document."""
    return list(json.loads(_PROFILE.read_bytes())["dns"])


def _snapshot(rows: list[dict[str, object]], domain: str = _DOMAIN) -> bytes:
    return json.dumps({"domain": domain, "dns": rows}).encode()


def test_snapshot_canonicalizes_once_and_redacts_raw_data(tmp_path: Path) -> None:
    path = tmp_path / "private-file.json"
    records = _records()
    path.write_bytes(_snapshot(records, "QuReddy.Test."))
    result = import_dns(path)
    assert result.target.locator == "qureddy:dns:qureddy.test"
    assert result.scan.scanner_name == "dns"
    assert result.scan.total_attempts == 0
    assert result.summary.readiness == Readiness.NOT_APPLICABLE
    assert result.summary.quscore is not None
    assert result.summary.quscore.scope == "dns"
    assert result.summary.quscore.score == 300 + (550 * result.summary.quscore.units + 300) // 600
    assert result.summary.quscore.rating is None
    assert result.summary.quscore.status == "provisional"
    assert result.summary.quscore.gaps == ("dane", "caa", "dnssec")
    assert result.summary.quscore_reason
    assert result.findings == ()
    assert result.summary.finding_count == 0
    assert result.coverage[0].state == CoverageState.COMPLETE
    assert result.coverage[1].state == CoverageState.NOT_RUN
    assert len(result.evidence) == len(records)
    assert all(
        item.asset_id == result.assets[0].id and item.identity_hash for item in result.evidence
    )
    output = result.model_dump_json()
    assert not any(value in output for value in (path.name, "mailto:", "v=spf1", '"values"'))
    assert ScanResult.model_validate_json(output) == result
    path.write_bytes(_snapshot(records[::-1]))
    assert import_dns(path).evidence == result.evidence


def test_error_observations_are_a_completed_import(tmp_path: Path) -> None:
    path = tmp_path / "snapshot.json"
    row = {**_records()[0], "status": "error", "values": [], "dnssec": "indeterminate"}
    path.write_bytes(_snapshot([row]))
    result = import_dns(path)
    assert result.scan.status == "completed"
    assert result.scan.total_attempts == 0
    assert result.coverage[0].state == CoverageState.FAILED
    assert result.evidence[0].dns is not None
    assert result.evidence[0].dns.status == "error"


def test_snapshot_rejects_normalized_duplicate_questions(tmp_path: Path) -> None:
    row = _records()[0]
    path = tmp_path / "snapshot.json"
    path.write_bytes(_snapshot([row, {**row, "name": "QUREDDY.TEST."}]))
    with pytest.raises(TargetParseError, match="duplicate DNS question"):
        import_dns(path)


def test_snapshot_rejects_owner_without_label_boundary(tmp_path: Path) -> None:
    path = tmp_path / "private-file.json"
    row = {**_records()[0], "name": "privatequreddy.test"}
    path.write_bytes(_snapshot([row]))
    with pytest.raises(TargetParseError, match="owner") as caught:
        import_dns(path)
    assert "private" not in str(caught.value)


def test_snapshot_rejects_duplicate_json_keys_in_records(tmp_path: Path) -> None:
    path = tmp_path / "snapshot.json"
    data = _snapshot(_records()).replace(b'"name":', b'"name": "private", "name":', 1)
    path.write_bytes(data)
    with pytest.raises(TargetParseError, match="duplicate") as caught:
        import_dns(path)
    assert "private" not in str(caught.value)


@pytest.mark.parametrize("count", [0, 257])
def test_snapshot_limits_question_count(tmp_path: Path, count: int) -> None:
    path = tmp_path / "snapshot.json"
    record = _records()[0]
    path.write_bytes(_snapshot([{**record, "name": f"{i}.{_DOMAIN}"} for i in range(count)]))
    with pytest.raises(TargetParseError, match="256"):
        import_dns(path)


def test_snapshot_rejects_non_dns_fields() -> None:
    with pytest.raises(TargetParseError, match="domain"):
        import_dns(_PROFILE)


def test_snapshot_checks_byte_limit_before_decoding(tmp_path: Path) -> None:
    path = tmp_path / "snapshot.json"
    raw = _snapshot(_records()).ljust(_LIMIT)
    path.write_bytes(raw)
    assert import_dns(path).evidence
    path.write_bytes(raw + b"\xff")
    with pytest.raises(TargetParseError, match="4 MiB"):
        import_dns(path)


def test_snapshot_rejects_invalid_utf8_without_exposing_input(tmp_path: Path) -> None:
    path = tmp_path / "private-file.json"
    path.write_bytes(b'{"domain":"private\xff"}')
    with pytest.raises(TargetParseError, match="UTF-8") as caught:
        import_dns(path)
    assert "private" not in str(caught.value)
