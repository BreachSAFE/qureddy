# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved SMTP outcome → canonical finding → CSV and Nuclei identifiers."""

from __future__ import annotations

import csv
import json
from io import StringIO
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from typer.testing import CliRunner

from qureddy.cli import app
from qureddy.core.ids import canonicalize_scan_result, finding_identity_hash
from qureddy.output.csv_prisma import render_prisma_csv
from qureddy.output.nuclei_jsonl import render_nuclei_jsonl
from qureddy.scanners.email.report import import_email

if TYPE_CHECKING:
    from qureddy.core.models import Finding, ScanResult


_RECEIPT = Path(__file__).parent / "fixtures/email/delivery.json"
_OUTCOMES = ("unknown", "plaintext", "starttls_unavailable", "starttls_failed", "encrypted")
_RULE = "email.smtp.session"


def _scan(path: Path, outcome: str, *, replay: bool = False) -> ScanResult:
    """Hold crypto fields constant. Even the encrypted record lacks negotiation details."""
    data = json.loads(_RECEIPT.read_bytes())
    local = data["local"]
    session = local["transport"]
    for key in ("tls", "cipher", "group"):
        del session[key]
    session["outcome"] = outcome
    passed = local["dkim"]
    failed = dict(passed, signature_sha256="f" * 64, verified=False, reason="bad_signature")
    local["dkim"] = [passed, failed]
    if replay:
        session["utc"] = "2026-12-25T12:00:00Z"
        local["run_id"] = "b" * 32
        local["dkim"].reverse()
        for sig in local["dkim"]:
            sig["message_sha256"] = "d" * 64
    path.write_text(json.dumps(data, sort_keys=replay), encoding="utf-8")
    return import_email("qureddy.test", path)


def _session(scan: ScanResult) -> Finding:
    (session,) = [item for item in scan.findings if item.rule_id == _RULE]
    return session


def test_distinct_saved_outcomes_share_only_the_rule(tmp_path: Path) -> None:
    """One domain and five outcomes formerly produced one shared finding hash."""
    scans = [_scan(tmp_path / "receipt.json", outcome) for outcome in _OUTCOMES]
    sessions = [_session(scan) for scan in scans]
    assert len({f.finding_hash for f in sessions}) == len(_OUTCOMES)
    assert len({f.id for f in sessions}) == len(_OUTCOMES)
    assert {f.finding_type for f in sessions} == {f"{_RULE}.{value}" for value in _OUTCOMES}
    assert len({f.asset_id for f in sessions}) == 1
    assert len({tuple(f.finding_hash for f in scan.findings if f.dkim) for scan in scans}) == 1


def test_absent_session_keeps_delivery_identity(tmp_path: Path) -> None:
    """Missing transport evidence must not become a session with an unknown outcome."""
    data = json.loads(_RECEIPT.read_bytes())
    del data["local"]["transport"]
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    scan = import_email("qureddy.test", path)
    (delivery,) = [f for f in scan.findings if f.dkim is None]
    assert delivery.finding_type == delivery.rule_id == "email.delivery"
    assert delivery.finding_hash != _session(_scan(path, "unknown")).finding_hash


@pytest.mark.parametrize("outcome", _OUTCOMES)
def test_session_identity_ignores_delivery_and_signature_order(
    tmp_path: Path, outcome: str
) -> None:
    """New observations retain their own evidence IDs without splitting the finding."""
    original = _session(_scan(tmp_path / "first.json", outcome))
    replay = _scan(tmp_path / "replay.json", outcome, replay=True)
    repeated = _session(replay)
    assert original.evidence_ids != repeated.evidence_ids
    assert repeated.id == original.id
    assert repeated.finding_hash == original.finding_hash == finding_identity_hash(repeated)
    assert _session(canonicalize_scan_result(replay)) == repeated


def test_smtp_projection_links(tmp_path: Path) -> None:
    """The CSV and Nuclei records must carry the same outcome identity as ScanResult."""
    policy_names: set[str] = set()
    for outcome in _OUTCOMES:
        scan = _scan(tmp_path / "receipt.json", outcome)
        session = _session(scan)
        rows, events = StringIO(), StringIO()
        render_prisma_csv(scan, stream=rows)
        render_nuclei_jsonl(scan, stream=events)
        rows.seek(0)
        (row,) = [r for r in csv.DictReader(rows) if r["rule_id"] == _RULE]
        (event,) = [
            e
            for e in map(json.loads, events.getvalue().splitlines())
            if e["template-id"].split(":")[0] == _RULE
        ]
        assert row["finding_hash"] == session.finding_hash == event["meta"]["qureddy:finding_hash"]
        assert row["finding_type"] == session.finding_type
        assert row["title"] == session.title == event["info"]["name"]
        assert session.title in row["Policy Name"]
        assert row["evidence_id"] == session.evidence_ids[0]
        assert event["meta"]["qureddy:evidence_ids"] == list(session.evidence_ids)
        policy_names.add(row["Policy Name"])
    assert len(policy_names) == len(_OUTCOMES)


def _session_hashes(scan: str, csv_text: str, events: str) -> tuple[str, str, str]:
    """Match the rule in each format without assuming a particular record order."""
    (finding,) = [row for row in json.loads(scan)["findings"] if row["rule_id"] == _RULE]
    (row,) = [item for item in csv.DictReader(StringIO(csv_text)) if item["rule_id"] == _RULE]
    (event,) = [
        item for item in map(json.loads, events.splitlines()) if item.get("template-id") == _RULE
    ]
    assert event["finding_hash"] == event["info"]["metadata"]["finding_hash"]
    return finding["finding_hash"], row["finding_hash"], event["finding_hash"]


@pytest.mark.parametrize("outcome", _OUTCOMES)
def test_independent_invocations_and_bundle_agree(tmp_path: Path, outcome: str) -> None:
    """The same conclusion must keep its hash through JSON, JSONL, CSV and Nuclei."""
    receipt = tmp_path / "receipt.json"
    digest = _session(_scan(receipt, outcome)).finding_hash
    args = ["scan", "email", str(receipt)]
    runner = CliRunner()
    direct = []
    for fmt in ("json", "csv", "jsonl", "nuclei"):
        result = runner.invoke(app, [*args, "--format", fmt])
        assert result.exit_code == 0, result.stderr
        direct.append(result.stdout)
    assert _session_hashes(*direct[:3]) == (digest,) * 3
    assert f"{_RULE}:{digest}" in {
        e["template-id"] for e in map(json.loads, direct[3].splitlines())
    }
    _scan(receipt, outcome, replay=True)
    folder = tmp_path / "bundle"
    result = runner.invoke(app, [*args, "--output-dir", str(folder)])
    assert result.exit_code == 0, result.stderr
    files = [(folder / name).read_text() for name in ("scan.json", "findings.csv", "scan.jsonl")]
    assert _session_hashes(*files) == (digest,) * 3


def test_unsigned_observation_has_its_own_identity(tmp_path: Path) -> None:
    """One saved hop must not merge 'unsigned' into 'not examined' (#1642)."""
    data = json.loads(_RECEIPT.read_bytes())
    local = data["local"]
    sig = local.pop("dkim")
    local.update(author_domain=sig["from_domain"], message_sha256=sig["message_sha256"])
    path = tmp_path / "delivery.json"
    scans = []
    for checked in (False, True, True, False):
        local["dkim"] = [] if checked else None
        path.write_text(json.dumps(data), encoding="utf-8")
        scans.append(import_email(None, path))

    unexamined, unsigned, replay, original = scans
    assert _session(unexamined).finding_hash == _session(unsigned).finding_hash
    assert unexamined.evidence[0].id != unsigned.evidence[0].id
    assert unexamined.evidence == original.evidence
    assert unsigned.evidence == replay.evidence
    (absence,) = [f for f in unsigned.findings if f.rule_id == "email.dkim.unsigned"]
    assert absence.evidence_ids == (unsigned.evidence[0].id,)
    assert absence.severity.value == "medium"
    unknown = next(f for f in unexamined.findings if f.rule_id == "email.dkim.unexamined")
    assert unknown.severity.value == "info"
    assert absence.finding_hash not in {f.finding_hash for f in unexamined.findings}
    assert unsigned.findings == replay.findings
    assert unexamined.findings == original.findings
    _assert_examination_projections(scans)


def _assert_examination_projections(scans: list[ScanResult]) -> None:
    """First-seen deduplication must retain both message states and exactly one hop."""
    expected = {_RULE, "email.dkim.unsigned", "email.dkim.unexamined"}
    first_by_hash: dict[str, str] = {}
    for scan in scans:
        rows, events = StringIO(), StringIO()
        render_prisma_csv(scan, stream=rows)
        render_nuclei_jsonl(scan, stream=events)
        rows.seek(0)
        exported = {r["finding_hash"]: r["rule_id"] for r in csv.DictReader(rows)}
        assert exported == {
            event["meta"]["qureddy:finding_hash"]: event["template-id"].partition(":")[0]
            for event in map(json.loads, events.getvalue().splitlines())
        }
        for key, rule in exported.items():
            first_by_hash.setdefault(key, rule)
    assert len(first_by_hash) == len(expected)
    assert set(first_by_hash.values()) == expected
