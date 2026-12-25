# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved DNS snapshot → bounded policy evidence → reproducible scoped assessment."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

from qureddy.scanners.email.report import import_email

if TYPE_CHECKING:
    from pathlib import Path

# Controlled publisher snapshot. Two answers differ only in owner or status.
_RECORD = {
    "name": "QuReddy.Test.",
    "rrtype": "TXT",
    "values": ["v=spf1 ip4:127.0.0.1 -all"],
    "source": "lab",
    "observed_at": "2026-12-24T21:53:53Z",
}


def test_snapshot_has_no_claim_of_message_verification(tmp_path: Path) -> None:
    path = tmp_path / "snapshot.json"
    policy = {
        **_RECORD,
        "name": "_dmarc.qureddy.test",
        "values": ["v=DMARC1; p=reject; rua=mailto:private@qureddy.test"],
    }
    path.write_text(json.dumps({"domain": "qureddy.test", "dns": [_RECORD, policy]}))
    result = import_email(None, path)
    assert result.target.host == "qureddy.test"
    assert result.summary.quscore.scope == "policy"
    assert result.summary.quscore.score is None
    assert any(f.rule_id == "email.dmarc" for f in result.findings)
    assert any(f.rule_id == "email.spf" for f in result.findings)
    assert len({ev.identity_hash for ev in result.evidence}) == 2
    assert "private@" not in result.model_dump_json()
    assert all(ev.email is None for ev in result.evidence)
    assert all(f.evidence_ids for f in result.findings)


@pytest.mark.parametrize(
    "change",
    [
        {"status": "error"},
        {"status": "nodata"},
        {"name": "x..test"},
        {"values": []},
        {"values": ["a\r\nb"]},
        {"observed_at": "2026-12-24"},
    ],
)
def test_reject_contradictory_dns(tmp_path: Path, change: dict[str, object]) -> None:
    path = tmp_path / "bad.json"
    path.write_text(json.dumps({"domain": "qureddy.test", "dns": [{**_RECORD, **change}]}))
    with pytest.raises(ValueError, match="dns"):
        import_email(None, path)


def test_duplicate_owner_in_snapshot(tmp_path: Path) -> None:
    path = tmp_path / "dup.json"
    data = {"domain": "qureddy.test", "dns": [_RECORD, {**_RECORD, "name": "qureddy.test"}]}
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="duplicate DNS"):
        import_email(None, path)
