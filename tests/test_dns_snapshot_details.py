# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Snapshot → per-RR typed metadata → stable public evidence, independent of input order."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest
from pydantic import ValidationError

from qureddy.core.dns import DNSObservation, DNSRecord
from qureddy.core.email import EmailReceipt
from qureddy.core.errors import TargetParseError
from qureddy.core.models import ScanResult
from qureddy.scanners.dns.report import import_dns

if TYPE_CHECKING:
    from pathlib import Path

_DS = "12345 15 2 " + "ab" * 32
_OTHER = "9876 13 2 " + "cd" * 32
_ROW = {
    "name": "qureddy.test",
    "rrtype": "DS",
    "source": "fixture",
    "observed_at": "2026-12-24T20:00:00Z",
}


def _read(tmp_path: Path, *values: str) -> ScanResult:
    path = tmp_path / "snapshot.json"
    data = {"domain": _ROW["name"], "dns": [{**_ROW, "values": values}]}
    path.write_text(json.dumps(data), encoding="utf-8")
    return import_dns(path)


def test_multiple_ds_records_keep_one_question_and_both_algorithms(tmp_path: Path) -> None:
    result = _read(tmp_path, _DS, _OTHER)
    (item,) = result.evidence
    assert item.dns
    assert {detail.algorithm for detail in item.dns.details if detail.rrtype == "DS"} == {13, 15}
    assert _read(tmp_path, _OTHER, _DS, _DS).evidence == result.evidence
    assert _read(tmp_path, _DS).evidence[0].id != item.id
    raw = result.model_dump_json()
    assert "ab" * 32 not in raw
    assert ScanResult.model_validate_json(raw) == result


@pytest.mark.parametrize("change", [{"rrtype": "TXT"}, {"status": "nodata"}, {"status": "error"}])
def test_replay_rejects_contradictory_detail(tmp_path: Path, change: dict[str, str]) -> None:
    observed = _read(tmp_path, _DS).evidence[0].dns
    assert observed
    with pytest.raises(ValidationError):
        DNSObservation.model_validate({**observed.model_dump(), **change})


def test_snapshot_cannot_assert_its_own_derived_fields() -> None:
    with pytest.raises(ValidationError):
        DNSRecord.model_validate({**_ROW, "values": [_DS], "details": []})


def test_invalid_metadata_never_reaches_outputs(tmp_path: Path) -> None:
    with pytest.raises(TargetParseError) as caught:
        _read(tmp_path, "12345 15 2 PRIVATE_DATA")
    assert "PRIVATE_DATA" not in str(caught.value)


def test_dnssec_inventory_alone_is_not_a_mail_policy() -> None:
    with pytest.raises(ValidationError, match="unsupported email policy record type"):
        EmailReceipt.model_validate({"domain": _ROW["name"], "dns": [{**_ROW, "values": [_DS]}]})


def test_empty_details_do_not_change_existing_public_fields() -> None:
    observation = DNSRecord.model_validate({**_ROW, "status": "nodata"}).observation()
    assert observation.details == ()
    assert "details" not in observation.model_dump()
