# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Check that the JSONL stream projects the canonical scan in order.

scan.json + scan.jsonl → findings, optional TLS suite rows, summary → record count
"""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from scripts.bundle_json import read_object, same_json

from qureddy.output.tls13_suites import tls13_suite_rows

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult

_OPTIONAL_FIELDS = (
    "quscore",
    "quscore_reason",
    "policy_score",
    "delivery_scores",
    "signature_exposure",
)
_SUMMARY_FIELDS = (
    "readiness",
    "nist_levels",
    "nist_quantum_security_levels",
    "nist_quantum_security_level_max",
    "finding_count",
    "failure_category",
)


def _finding_key(finding: dict[str, Any]) -> tuple[Any, ...]:
    """Return the cross-format identity fields for one canonical finding."""
    return (
        finding.get("rule_id"),
        finding.get("protocol_version"),
        finding.get("algorithm"),
        finding.get("runtime"),
        finding.get("severity"),
        tuple(finding.get("cwe_ids") or ()),
    )


def _jsonl_key(record: dict[str, Any]) -> tuple[Any, ...]:
    """Project a JSONL record onto the canonical finding identity fields."""
    info = record.get("info", {})
    metadata = info.get("metadata", {})
    return _finding_key(
        {
            "rule_id": record.get("template-id"),
            "protocol_version": metadata.get("protocol_version"),
            "algorithm": metadata.get("algorithm"),
            "runtime": metadata.get("runtime"),
            "severity": info.get("severity"),
            "cwe_ids": metadata.get("cwe_ids"),
        }
    )


def _suite_start(records: list[dict[str, Any]], result: ScanResult) -> int:
    """Match each suite row to its canonical observation, including failed probes."""
    expected = [{"type": "tls13_ciphersuite", **row} for row in tls13_suite_rows(result)]
    boundary = len(records) - 1 - len(expected)
    if boundary < 0 or not same_json(records[boundary:-1], expected):
        raise ValueError("scan.jsonl: TLS 1.3 suite rows differ from scan.json evidence")
    return boundary


def _read_records(path: Path) -> list[dict[str, Any]]:
    """Read JSONL records with line-specific diagnostics."""
    records: list[dict[str, Any]] = []
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        records.append(read_object(line, f"{path.name}:{line_number}"))
    return records


def _check_summary(summary: dict[str, Any], scan: dict[str, Any]) -> None:
    """Require a final summary for this scan before checking the preceding rows."""
    if summary.get("type") != "scan_summary":
        raise ValueError("scan.jsonl: final record is not scan_summary")
    if summary.get("scan_id") != scan.get("scan_id"):
        raise ValueError("scan.jsonl: summary scan_id does not match scan.json")
    if summary.get("status") != scan.get("status"):
        raise ValueError("scan.jsonl: summary status does not match scan.json")


def _check_tls_timing(summary: dict[str, Any], canonical: dict[str, Any]) -> None:
    """Check run totals and one duration per attempted legacy sweep, including timeouts."""
    for field in ("duration_ms", "total_attempts"):
        value = canonical["scan"].get(field)
        if type(value) is not int or value < 0 or not same_json(summary.get(field), value):
            raise ValueError(f"scan.jsonl: missing or inconsistent TLS {field}")
    timed = sum(
        row.get("duration_ms") is not None
        or (row.get("probe_result") or {}).get("duration_ms") is not None
        for row in canonical["evidence"]
    )
    if timed != canonical["scan"]["total_attempts"]:
        raise ValueError("scan.json: timed TLS attempts differ from total_attempts")
    coverage = canonical.get("coverage", [])
    if not same_json(summary.get("coverage"), coverage):
        raise ValueError("scan.jsonl: TLS coverage differs from scan.json")
    _check_sweep_durations(coverage, canonical["evidence"])


def _check_sweep_durations(coverage: list[dict[str, Any]], evidence: list[dict[str, Any]]) -> None:
    """Match elapsed times in collection order. A skipped runtime has no observation."""
    observed = [
        (row["runtime"], row["protocol_version"], row.get("duration_ms"))
        for row in evidence
        if row["evidence_type"] == "tls.legacy.protocol" and row.get("protocol_version") is not None
    ]
    measured = []
    for receipt in coverage:
        if receipt["collector"] != "tls.legacy_cipher_sweep":
            continue
        duration = receipt.get("duration_ms")
        if receipt["state"] == "not_run":
            if duration is not None:
                raise ValueError("scan.json: skipped legacy sweep has a duration")
            continue
        if type(duration) is not int or duration < 0:
            raise ValueError("scan.json: attempted legacy sweep lacks a valid duration")
        measured.append((receipt["runtime"], receipt["scope"], duration))
    if not same_json(observed, measured):
        raise ValueError("scan.json: TLS sweep timings differ from protocol evidence")


def _jsonl_findings(
    path: Path, canonical: dict[str, Any], result: ScanResult
) -> tuple[dict[str, Any], list[dict[str, Any]], int]:
    """Validate the finding, TLS suite and summary sections of one JSONL stream."""
    scan = canonical["scan"]
    records = _read_records(path)
    if not records:
        raise ValueError("scan.jsonl: no records")
    summary = records[-1]
    _check_summary(summary, scan)
    if scan["scanner_name"] == "tls":
        _check_tls_timing(summary, canonical)
    findings = records[: _suite_start(records, result)]
    for record in findings:
        if record.get("type") == "scan_summary":
            raise ValueError("scan.jsonl: duplicate scan_summary")
        if record.get("type") == "tls13_ciphersuite":
            raise ValueError("scan.jsonl: unexpected TLS 1.3 suite row among findings")
        metadata = record.get("info", {}).get("metadata", {})
        if metadata.get("scan_id") != scan.get("scan_id"):
            raise ValueError("scan.jsonl: finding scan_id does not match scan.json")
    return summary, findings, len(records)


def validate_event_certificates(
    source: str, canonical: dict[str, Any], events: Iterable[dict[str, Any]], *, prefix: str = ""
) -> None:
    """Require the exact public PEM on each linked finding, even for repeated certificates."""
    pems = {
        row["id"]: pem
        for row in canonical["evidence"]
        if (pem := (row.get("certificate") or {}).get("pem")) is not None
    }
    linked = {
        row["id"]: row["evidence_ids"]
        for row in canonical["findings"]
        if any(ref in pems for ref in row["evidence_ids"])
    }
    key = prefix + "certificate_pem_by_evidence"
    for fields in events:
        refs = linked.pop(fields.get(prefix + "finding_id"), None)
        if refs is None and key not in fields:
            continue
        if not refs or fields.get(prefix + "evidence_ids") != refs:
            raise ValueError(f"{source}: certificate evidence owner differs from scan.json")
        expected = {ref: pems[ref] for ref in refs if ref in pems}
        if fields.get(key) != expected:
            raise ValueError(f"{source}: certificate PEM differs from scan.json")
    if linked:
        raise ValueError(f"{source}: missing certificate findings")


def _ocsf_links(event: dict[str, Any]) -> dict[str, Any]:
    """Verify that the enrichment names the event's own finding."""
    uid = event["finding_info"]["uid"]
    links = [row for row in event["enrichments"] if row["name"] == "finding_info.uid"]
    if len(links) != 1 or links[0]["value"] != uid:
        raise ValueError("scan.ocsf.jsonl: invalid finding enrichment")
    return {**links[0]["data"], "finding_id": uid}


def _validate_event_streams(
    run_dir: Path, canonical: dict[str, Any], findings: list[dict[str, Any]]
) -> None:
    """Check the mandatory native stream and the requested finding-only exports."""
    native = (row["info"]["metadata"] for row in findings)
    validate_event_certificates("scan.jsonl", canonical, native)
    nuclei = run_dir / "scan.nuclei.jsonl"
    if nuclei.is_file():
        metadata = (row["meta"] for row in _read_records(nuclei))
        validate_event_certificates(nuclei.name, canonical, metadata, prefix="qureddy:")
    ocsf = run_dir / "scan.ocsf.jsonl"
    if ocsf.is_file():
        links = (_ocsf_links(row) for row in _read_records(ocsf))
        validate_event_certificates(ocsf.name, canonical, links)


def validate_jsonl_parity(run_dir: Path, canonical: dict[str, Any], result: ScanResult) -> int:
    """Validate JSONL correlation and parity with native JSON findings."""
    summary = canonical["summary"]
    findings = canonical["findings"]
    jsonl_summary, jsonl_findings, count = _jsonl_findings(
        run_dir / "scan.jsonl", canonical, result
    )
    scanner = canonical["scan"]["scanner_name"]
    if scanner in {"cert", "dns", "email"} and not same_json(
        jsonl_summary.get(f"{scanner}_evidence"), canonical["evidence"]
    ):
        raise ValueError(f"scan.jsonl: {scanner} evidence differs from scan.json")
    chain = [
        cert
        for row in canonical["evidence"]
        if (cert := row.get("certificate")) and cert.get("chain")
    ]
    if not same_json(jsonl_summary.get("certificate_chain", []), chain):
        raise ValueError("scan.jsonl: certificate chain differs from scan.json")
    _validate_event_streams(run_dir, canonical, jsonl_findings)
    for field in _OPTIONAL_FIELDS:
        if (field in summary) != (field in jsonl_summary) or not same_json(
            summary.get(field), jsonl_summary.get(field)
        ):
            raise ValueError(f"scan.jsonl: summary field drift: {field}")
    for field in _SUMMARY_FIELDS:
        if jsonl_summary.get(field) != summary.get(field):
            raise ValueError(f"JSONL summary field drift: {field}")
    expected_keys = sorted(
        _finding_key(finding) for finding in findings if isinstance(finding, dict)
    )
    actual_keys = sorted(_jsonl_key(record) for record in jsonl_findings)
    if actual_keys != expected_keys:
        raise ValueError("JSONL finding identity drift")
    return count
