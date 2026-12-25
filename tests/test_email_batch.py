# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Two controlled copies of a lab receipt → separate assets, sources and scores."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from qureddy.scanners.email.report import import_email

_FIXTURE = Path(__file__).parent / "fixtures" / "email" / "delivery.json"


def test_independent_delivery_assets_and_grades(tmp_path: Path) -> None:
    first = json.loads(_FIXTURE.read_bytes())["local"]
    second = json.loads(_FIXTURE.read_bytes())["local"]
    second["run_id"] = "a" * 32
    second["transport"]["group"] = "X25519"
    path = tmp_path / "batch.json"
    path.write_text(json.dumps({"deliveries": [first, second]}))
    result = import_email(None, path)
    assert len({asset.identity_hash for asset in result.assets}) == 3
    assert len({ev.id for ev in result.evidence}) == 4
    observations = {ev.id: ev.asset_id for ev in result.evidence}
    for finding in result.findings:
        assert all(observations[ref] == finding.asset_id for ref in finding.evidence_ids)
    assert result.summary.quscore.score == 640
    assert sorted(s.score for s in result.summary.delivery_scores.values()) == [640, 725]
    assert all(s.factors for s in result.summary.delivery_scores.values())
    path.write_text(json.dumps({"deliveries": [second, first]}))
    replay = import_email(None, path)
    assert replay.evidence == result.evidence
    assert replay.findings == result.findings
    assert replay.summary == result.summary


def test_duplicate_delivery_scope_rejected(tmp_path: Path) -> None:
    local = json.loads(_FIXTURE.read_bytes())["local"]
    path = tmp_path / "batch.json"
    path.write_text(json.dumps({"deliveries": [local, local]}))
    with pytest.raises(ValueError, match="duplicate delivery"):
        import_email(None, path)


def test_dns_must_never_inherit_delivery_grade(tmp_path: Path) -> None:
    receipt = json.loads(_FIXTURE.read_bytes())
    receipt["domain"] = "qureddy.test"
    receipt["dns"] = [
        {
            "name": "qureddy.test",
            "rrtype": "TXT",
            "values": ["v=spf1 -all"],
            "source": "fixture",
            "observed_at": "2026-12-24T23:00:00Z",
        }
    ]
    path = tmp_path / "mixed.json"
    path.write_text(json.dumps(receipt))
    scan = import_email(None, path)
    for finding in scan.findings:
        metadata = scan.quscore_metadata_for(finding)
        if finding.rule_id in {"email.dkim.signature", "email.smtp.session"}:
            assert metadata["quscore"] == 725
        else:
            assert metadata["quscore_scope"] == "policy"
            assert metadata["quscore"] == 400
