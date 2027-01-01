# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Canonical assessment → saved reports → subject, factor and finding parity checks."""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING, Any
from uuid import UUID

import pytest

from qureddy.core.ids import canonicalize_scan_result
from qureddy.output._finding_common import SEVERITY_TO_OCSF
from qureddy.output.index import build_index
from qureddy.output.json import render_json
from qureddy.output.jsonl import render_jsonl
from qureddy.output.nuclei_jsonl import NucleiEvent, render_nuclei_jsonl
from qureddy.output.ocsf import render_ocsf
from qureddy.output.sarif import render_sarif
from qureddy.scanners.email.report import import_email
from tests.output_fixture import _build_result
from tests.test_quscore_bugs import _tls_scan
from tests.test_quscore_ssh import CLASSICAL, HYBRID
from tests.test_ssh_scanner import _run

if TYPE_CHECKING:
    from qureddy.core.models import Finding, ScanResult

_EMAIL = Path(__file__).parent / "fixtures/email"


def _records(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_bytes().splitlines()]


def _check_saved_reports(scan: ScanResult, folder: Path) -> None:
    """Compare actual files from one run, including an empty event stream."""
    for name, render in (
        ("report.json", render_json),
        ("native.jsonl", render_jsonl),
        ("nuclei.jsonl", render_nuclei_jsonl),
        ("ocsf.jsonl", render_ocsf),
        ("report.sarif", render_sarif),
    ):
        with (folder / name).open("w", encoding="utf-8") as stream:
            render(scan, stream=stream)
    report = json.loads((folder / "report.json").read_bytes())
    summary = _records(folder / "native.jsonl")[-1]
    assert summary["type"] == "scan_summary"
    for key in ("quscore", "quscore_reason"):
        assert (key in summary) == (key in report["summary"])
        assert summary.get(key) == report["summary"].get(key)
    assert summary["coverage"] == report.get("coverage", [])
    _check_sarif(scan, json.loads((folder / "report.sarif").read_bytes()))
    _check_ocsf(scan, _records(folder / "ocsf.jsonl"))
    _check_nuclei(scan, _records(folder / "nuclei.jsonl"))


def _check_sarif(scan: ScanResult, document: dict[str, Any]) -> None:
    """A run owns the assessment even if there are no alerts."""
    assert document["version"] == "2.1.0"
    (run,) = document["runs"]
    assert run["automationDetails"]["id"] == scan.scan.scan_id
    assert UUID(run["automationDetails"]["guid"]).version == 5
    metadata = scan.summary.quscore_metadata()
    fields = run["properties"]
    assert fields["qureddy:target.locator"] == scan.target.locator
    assert fields.get("qureddy:assessment", {}) == metadata
    if metadata:
        assert fields["qureddy:assessment.locator"] == scan.target.locator
    else:
        assert "qureddy:assessment.locator" not in fields
    findings = {finding.id: finding for finding in scan.findings}
    assert len(run["results"]) == len(scan.findings)
    for result in run["results"]:
        props = result["properties"]
        finding = findings[props["finding_id"]]
        assert result["ruleId"] == finding.rule_id
        assert result["fingerprints"]["finding_hash"] == finding.finding_hash
        _check_cvss(finding, [props])
        assert {k: v for k, v in props.items() if k.startswith("quscore")} == metadata


def _check_cvss(finding: Finding, rows: list[dict[str, Any]]) -> None:
    """A supplied zero is numeric. Missing scores and vectors stay absent."""
    scores = [row["cvss_score"] for row in rows if "cvss_score" in row]
    vectors = [row["cvss_metrics"] for row in rows if "cvss_metrics" in row]
    if finding.cvss_score is None:
        assert not scores
    else:
        assert scores == [finding.cvss_score]
        assert type(scores[0]) in (int, float)
    assert vectors == ([] if finding.cvss_metrics is None else [finding.cvss_metrics])


def _check_ocsf_finding(scan: ScanResult, finding: Finding, event: dict[str, Any]) -> None:
    """One finding retains all its evidence and one vulnerability per mapped weakness."""
    assert event["status_id"] == 1
    assert event.get("status", "New") == "New"
    assert "data" not in event["finding_info"]
    entries = event["enrichments"]
    (link,) = [entry for entry in entries if entry["name"] == "finding_info.uid"]
    assert link["value"] == finding.id
    data = link["data"]
    assert data["finding_hash"] == finding.finding_hash
    assert data["asset_id"] == finding.asset_id
    assert data["scan_id"] == scan.scan.scan_id
    assert data["evidence_ids"] == list(finding.evidence_ids)
    _check_cvss(finding, [entry["data"] for entry in entries])
    if not finding.cwe_ids:
        assert "cwe_ids" not in data
        assert (event["class_uid"], event["type_uid"]) == (2004, 200401)
        assert "vulnerabilities" not in event
        return
    assert (event["class_uid"], event["type_uid"]) == (2002, 200201)
    assert data["cwe_ids"] == list(finding.cwe_ids)
    vulnerabilities = event["vulnerabilities"]
    assert [item["cwe"]["uid"] for item in vulnerabilities] == list(finding.cwe_ids)
    for item in vulnerabilities:
        assert item["severity"] == finding.severity.value
        assert "cwes" not in item
        assert "cvss" not in item


def _check_ocsf(scan: ScanResult, events: list[dict[str, Any]]) -> None:
    """QuScore is higher-is-better subject context, independent of event severity."""
    assert len(events) == len(scan.findings)
    metadata = scan.summary.quscore_metadata()
    findings = {f.id: f for f in scan.findings}
    for event in events:
        finding = findings[event["finding_info"]["uid"]]
        _check_ocsf_finding(scan, finding, event)
        assert event["severity_id"] == SEVERITY_TO_OCSF[finding.severity]
        assert event["metadata"]["version"] == "1.6.0"
        assert event["time"] == event["metadata"]["logged_time"]
        assert event["time"] == int(scan.scan.completed_at.timestamp() * 1000)
        enrichments = event["enrichments"]
        assert all("data" in entry for entry in enrichments)
        assert not {"risk_score", "risk_rating"}.intersection(e["type"] for e in enrichments)
        assessments = [e for e in enrichments if e["type"] == "qureddy_assessment"]
        assert [e["data"] for e in assessments] == ([metadata] if metadata else [])
        if assessments:
            assert assessments[0]["value"] == scan.target.locator


def _check_nuclei(scan: ScanResult, events: list[dict[str, Any]]) -> None:
    """Strict Nuclei consumers receive real findings only, with unchanged identifiers."""
    metadata = {f"qureddy:{k}": v for k, v in scan.summary.quscore_metadata().items()}
    findings = {f.id: f for f in scan.findings}
    assert len(events) == len(scan.findings)
    for row in events:
        event = NucleiEvent.model_validate(row)
        meta = row["meta"]
        finding = findings[meta["qureddy:finding_id"]]
        assert event.info.severity == finding.severity.value
        assert meta["qureddy:finding_hash"] == finding.finding_hash
        assert meta["qureddy:evidence_ids"] == list(finding.evidence_ids)
        assert {k: v for k, v in meta.items() if k.startswith("qureddy:quscore")} == metadata


def test_scored_tls_without_findings(tmp_path: Path) -> None:
    """The complete handshake control scores 820 without manufacturing a finding."""
    scan = _tls_scan()
    assert not scan.findings
    assert scan.summary.quscore is not None
    assert scan.summary.quscore.score == 820
    _check_saved_reports(scan, tmp_path)


@pytest.mark.parametrize("group", [CLASSICAL, HYBRID])
def test_ssh_offers_keep_their_scope_and_direction(tmp_path: Path, group: str) -> None:
    """Both high and low offers remain assessments of that server's advertised set."""
    if group == CLASSICAL:
        scan = _run((group,), ("ssh-ed25519",))
        expected = 475
    else:
        scan = _run(
            (group,),
            ("ssh-ed25519",),
            ciphers=("aes128-ctr",),
            macs=("hmac-sha2-256",),
            strict_kex=True,
        )
        expected = 775
    metadata = scan.summary.quscore_metadata()
    assert metadata["quscore"] == expected
    assert metadata["quscore_direction"] == "higher_is_better"
    assert metadata["quscore_scope"] == "offered"
    _check_saved_reports(scan, tmp_path)


def test_absent_score_omits_assessment_fields(tmp_path: Path) -> None:
    """A result without score or explanation has no QuScore metadata."""
    base = _build_result()
    unmeasured = tuple(row.model_copy(update={"cipher_suite": None}) for row in base.evidence)
    summary = base.summary.model_copy(update={"quscore": None, "quscore_reason": None})
    scan = canonicalize_scan_result(
        base.model_copy(update={"evidence": unmeasured, "summary": summary})
    )
    assert not scan.summary.quscore_metadata()
    _check_saved_reports(scan, tmp_path)


def test_limited_score_retains_reason_and_zero_factors(tmp_path: Path) -> None:
    """Report limitations alongside the numeric score without dropping zero-valued factors."""
    scan = _run((CLASSICAL,), ("ssh-ed25519",))
    summary = scan.summary.model_copy(update={"quscore_reason": "Only two offers supplied."})
    assert summary.quscore is not None
    assert any(factor.points == 0 for factor in summary.quscore.factors)
    assert summary.quscore_metadata()["quscore_status"] == "limited"
    _check_saved_reports(scan.model_copy(update={"summary": summary}), tmp_path)


def test_same_rule_keeps_both_fingerprints_and_severities(tmp_path: Path) -> None:
    """A shared delivery assessment must not merge the good and bad signature events."""
    data = json.loads((_EMAIL / "delivery.json").read_bytes())
    passed = data["local"]["dkim"]
    failed = dict(passed, signature_sha256="f" * 64, verified=False, reason="bad_signature")
    data["local"]["dkim"] = [passed, failed]
    path = tmp_path / "mixed.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    scan = import_email(None, path)
    _check_saved_reports(scan, tmp_path)
    events = _records(tmp_path / "nuclei.jsonl")
    signatures = [e for e in events if "qureddy:dkim" in e["meta"]]
    assert len({e["template-id"] for e in signatures}) == 2
    assert {e["info"]["severity"] for e in signatures} == {"info", "medium"}


@pytest.mark.parametrize("source", ["delivery", "verified", "coverage"])
def test_saved_email_report_scope(tmp_path: Path, source: str) -> None:
    """Coverage-only mail retains a run assessment without a synthetic event."""
    receipt = _EMAIL / "delivery.json"
    if source == "verified":
        scan = import_email(None, _EMAIL / "delivery.eml", key_file=_EMAIL / "delivery-key.txt")
    elif source == "coverage":
        path = tmp_path / "provider.json"
        postmaster = json.loads(receipt.read_bytes())["postmaster"]
        path.write_text(json.dumps({"postmaster": {**postmaster, "daily": []}}))
        scan = import_email(None, path)
        assert not scan.findings
    else:
        scan = import_email(None, receipt)
    assert scan.summary.quscore_metadata()
    _check_saved_reports(scan, tmp_path)


def test_shared_index_rejects_duplicate_and_broken_links() -> None:
    """Reject duplicate assets, unresolved findings and orphan evidence before export."""
    result = _build_result()
    with pytest.raises(ValueError, match="duplicate"):
        build_index(result.model_copy(update={"assets": (result.assets[0], result.assets[0])}))
    broken = result.findings[0].model_copy(update={"evidence_ids": ("missing",)})
    with pytest.raises(ValueError, match="unresolved"):
        build_index(result.model_copy(update={"findings": (broken,)}))
    orphan = result.evidence[0].model_copy(update={"asset_id": "missing"})
    with pytest.raises(ValueError, match="missing asset"):
        build_index(result.model_copy(update={"evidence": (orphan,)}))
