#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Validate the correlated output bundle emitted by one QuReddy scan.

One canonical ``ScanResult`` is projected into JSON, JSONL, Rich4, Markdown, and CBOM.
This validator checks the machine contracts, the visible Rich contract, and
the independent CycloneDX 1.7 oracle without re-scanning or re-interpreting
the endpoint.  SARIF is accepted as an optional artifact once a SARIF renderer
exists; it is deliberately not fabricated by this tool.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from hashlib import sha256
from pathlib import Path
from typing import Any

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPOSITORY_ROOT))

from scripts.output_evidence import evidence_errors  # noqa: E402
from scripts.output_scores import validate_native, validate_rich_score  # noqa: E402
from tests.conformance.harness import official_errors, semantic_errors  # noqa: E402

_REQUIRED_ARTIFACTS = (
    "scan.json",
    "scan.cdx.json",
    "scan.jsonl",
    "scan.rich.txt",
    "scan.md",
    "cbom.md",
    "manifest.json",
)
_SUMMARY_FIELDS = (
    "readiness",
    "nist_quantum_security_levels",
    "nist_quantum_security_level_max",
    "finding_count",
    "failure_category",
)


def _parse_args() -> argparse.Namespace:
    """Parse one output-bundle validation request."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-dir", required=True, type=Path)
    parser.add_argument("--scanner", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument(
        "--check-evidence",
        action="store_true",
        help="Also reject claims unsupported by collected evidence.",
    )
    parser.add_argument(
        "--sarif",
        type=Path,
        help="Optional SARIF 2.1.0 artifact to validate when a renderer exists.",
    )
    return parser.parse_args()


def _unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject conflicting keys before the JSON decoder silently keeps the last."""
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate object member")
    return result


def _read_json(path: Path) -> dict[str, Any]:
    """Read one JSON object and fail with an artifact-specific message."""
    try:
        payload = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_fields)
    except (OSError, ValueError) as exc:
        raise ValueError(f"{path.name}: invalid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError(f"{path.name}: top level must be an object")
    return payload


def _validate_manifest(run_dir: Path, optional_artifacts: frozenset[str] = frozenset()) -> None:
    """Reject an incomplete or tampered bundle before validating projections."""
    manifest = _read_json(run_dir / "manifest.json")
    if manifest.get("schema_version") != "qureddy.output_bundle.v1":
        raise ValueError("manifest.json: unsupported schema_version")
    if manifest.get("status") != "complete":
        raise ValueError("manifest.json: bundle is not complete")
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list):
        raise ValueError("manifest.json: artifacts must be an array")
    names: list[str] = []
    for artifact in artifacts:
        if not isinstance(artifact, dict) or not isinstance(artifact.get("name"), str):
            raise ValueError("manifest.json: malformed artifact entry")
        name = artifact["name"]
        if Path(name).name != name:
            raise ValueError(f"manifest.json: invalid artifact name: {name}")
        names.append(name)
        path = run_dir / name
        try:
            data = path.read_bytes()
        except OSError as exc:
            raise ValueError(f"manifest.json: cannot read artifact {name}: {exc}") from exc
        if artifact.get("size") != len(data):
            raise ValueError(f"manifest.json: size mismatch for {path.name}")
        if artifact.get("sha256") != sha256(data).hexdigest():
            raise ValueError(f"manifest.json: digest mismatch for {path.name}")
    listed = set(names)
    if len(listed) != len(names):
        raise ValueError("manifest.json: duplicate artifact names")
    expected = set(_REQUIRED_ARTIFACTS) - {"manifest.json"}
    present = {
        path.name
        for path in run_dir.iterdir()
        if (path.is_file() and path.name != "manifest.json" and path.name not in optional_artifacts)
    }
    if listed != present or not expected <= listed:
        raise ValueError(f"manifest.json: artifact list does not match bundle: {listed ^ present}")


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


def _suite_start(records: list[dict[str, Any]], canonical: dict[str, Any]) -> int:
    """Check the suite rows between the findings and the final scan summary."""
    suites = canonical.get("tls13_ciphersuites", [])
    if not isinstance(suites, list) or any(not isinstance(row, dict) for row in suites):
        raise ValueError("scan.json: invalid TLS 1.3 suite list")
    boundary = len(records) - 1 - len(suites)
    if boundary < 0 or records[boundary:-1] != [
        {**row, "type": "tls13_ciphersuite"} for row in suites
    ]:
        raise ValueError("scan.jsonl: TLS 1.3 suite rows differ from scan.json")
    evidence_ids = {
        item["id"]
        for item in canonical.get("evidence", [])
        if isinstance(item, dict) and isinstance(item.get("id"), str)
    }
    for row in suites:
        ref = row.get("evidence_id")
        if not isinstance(ref, str) or not ref or ref not in evidence_ids:
            raise ValueError("scan.json: TLS 1.3 suite has no matching evidence")
    return boundary


def _jsonl_findings(
    path: Path, canonical: dict[str, Any]
) -> tuple[dict[str, Any], list[dict[str, Any]], int]:
    """Validate the finding, TLS suite and summary sections of one JSONL stream."""
    scan = canonical["scan"]
    records: list[dict[str, Any]] = []
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            record = json.loads(line, object_pairs_hook=_unique_fields)
        except ValueError as exc:
            raise ValueError(f"{path.name}:{line_number}: invalid JSONL: {exc}") from exc
        if not isinstance(record, dict):
            raise ValueError(f"{path.name}:{line_number}: record must be an object")
        records.append(record)
    if not records:
        raise ValueError("scan.jsonl: no records")
    summary = records[-1]
    if summary.get("type") != "scan_summary":
        raise ValueError("scan.jsonl: final record is not scan_summary")
    if summary.get("scan_id") != scan.get("scan_id"):
        raise ValueError("scan.jsonl: summary scan_id does not match scan.json")
    if summary.get("status") != scan.get("status"):
        raise ValueError("scan.jsonl: summary status does not match scan.json")
    findings = records[: _suite_start(records, canonical)]
    for record in findings:
        if record.get("type") == "tls13_ciphersuite":
            raise ValueError("scan.jsonl: unexpected TLS 1.3 suite row among findings")
        metadata = record.get("info", {}).get("metadata", {})
        if metadata.get("scan_id") != scan.get("scan_id"):
            raise ValueError("scan.jsonl: finding scan_id does not match scan.json")
    return summary, findings, len(records)


def _validate_sarif(path: Path, findings: list[Any]) -> int:
    """Validate the minimum SARIF 2.1.0 envelope and result shape."""
    payload = _read_json(path)
    if payload.get("version") != "2.1.0":
        raise ValueError("SARIF version must be 2.1.0")
    runs = payload.get("runs")
    if not isinstance(runs, list) or not runs:
        raise ValueError("SARIF runs must be a non-empty array")
    result_count = 0
    result_rule_ids: list[str] = []
    for run in runs:
        if not isinstance(run, dict) or not isinstance(run.get("tool", {}).get("driver"), dict):
            raise ValueError("SARIF run is missing tool.driver")
        results = run.get("results", [])
        if not isinstance(results, list):
            raise ValueError("SARIF run results must be an array")
        result_count += len(results)
        for result in results:
            if not isinstance(result, dict) or not isinstance(result.get("ruleId"), str):
                raise ValueError("SARIF result is missing ruleId")
            result_rule_ids.append(result["ruleId"])
    expected_rule_ids = sorted(
        finding["rule_id"] for finding in findings if isinstance(finding, dict)
    )
    if sorted(result_rule_ids) != expected_rule_ids:
        raise ValueError("SARIF finding identity drift")
    return result_count


def _load_canonical(run_dir: Path, scanner: str, target: str) -> dict[str, Any]:
    """Load and validate the native JSON document's identity and counts."""
    canonical = _read_json(run_dir / "scan.json")
    scan = canonical.get("scan")
    target_data = canonical.get("target")
    if not isinstance(scan, dict) or not isinstance(target_data, dict):
        raise ValueError("scan.json: scan and target must be objects")
    if scan.get("scanner_name") != scanner:
        raise ValueError("scan.json: scanner identity mismatch")
    if target_data.get("original_input") != target:
        raise ValueError("scan.json: target identity mismatch")
    if not isinstance(scan.get("scan_id"), str) or not scan["scan_id"]:
        raise ValueError("scan.json: scan_id is missing")
    summary = canonical.get("summary")
    findings = canonical.get("findings")
    if not isinstance(summary, dict) or not isinstance(findings, list):
        raise ValueError("scan.json: summary and findings must be present")
    if summary.get("finding_count") != len(findings):
        raise ValueError("scan.json: finding_count does not match findings")
    return canonical


def _validate_cbom(run_dir: Path) -> dict[str, Any]:
    """Validate CBOM bytes with the pinned schema and semantic oracle."""
    cbom = _read_json(run_dir / "scan.cdx.json")
    errors = official_errors(cbom) + semantic_errors(cbom)
    if errors:
        raise ValueError(f"scan.cdx.json: {' | '.join(errors)}")
    if cbom.get("bomFormat") != "CycloneDX" or cbom.get("specVersion") != "1.7":
        raise ValueError("scan.cdx.json: expected CycloneDX 1.7")
    return cbom


def _validate_cbom_identity(cbom: dict[str, Any], scanner: str, target: str) -> None:
    """Ensure CBOM metadata identifies the same scan target and scanner."""
    properties = {
        item.get("name"): item.get("value")
        for item in cbom.get("metadata", {}).get("properties", [])
        if isinstance(item, dict)
    }
    if properties.get("qureddy:scan.scanner_name") != scanner:
        raise ValueError("scan.cdx.json: scanner identity mismatch")
    if properties.get("qureddy:target.original_input") != target:
        raise ValueError("scan.cdx.json: target identity mismatch")


def _cbom_property_values(cbom: dict[str, Any], name: str) -> list[str]:
    """Return every value for one metadata property, preserving multi-values."""
    return [
        item["value"]
        for item in cbom.get("metadata", {}).get("properties", [])
        if isinstance(item, dict)
        and item.get("name") == name
        and isinstance(item.get("value"), str)
    ]


def _validate_cbom_summary(
    cbom: dict[str, Any], scan: dict[str, Any], summary: dict[str, Any]
) -> None:
    """Reject CBOM summary properties that contradict canonical scan JSON (#922)."""
    score = summary.get("quscore") or {}
    fields = {
        "quscore": ("qureddy:scan.quscore", [score.get("score")]),
        "quscore_rating": ("qureddy:scan.quscore_rating", [score.get("rating")]),
        "status": ("qureddy:scan.status", [scan.get("status")]),
        "readiness": ("qureddy:scan.readiness", [summary.get("readiness")]),
        "failure_category": (
            "qureddy:scan.failure_category",
            [summary.get("failure_category")],
        ),
        "nist_quantum_security_levels": (
            "qureddy:scan.nist_quantum_security_level",
            summary.get("nist_quantum_security_levels"),
        ),
        "nist_quantum_security_level_max": (
            "qureddy:scan.nist_quantum_security_level_max",
            [summary.get("nist_quantum_security_level_max")],
        ),
    }
    for field, (property_name, expected_values) in fields.items():
        actual_values = _cbom_property_values(cbom, property_name)
        if not expected_values or expected_values == [None]:
            if actual_values:
                raise ValueError(f"CBOM summary field drift: {field}")
            continue
        expected = [str(value) for value in expected_values]
        if actual_values != expected:
            raise ValueError(f"CBOM summary field drift: {field}")


def _validate_jsonl_parity(run_dir: Path, canonical: dict[str, Any]) -> int:
    """Validate JSONL correlation and parity with native JSON findings."""
    summary = canonical["summary"]
    findings = canonical["findings"]
    jsonl_summary, jsonl_findings, count = _jsonl_findings(run_dir / "scan.jsonl", canonical)
    for field in _SUMMARY_FIELDS:
        if jsonl_summary.get(field) != summary.get(field):
            raise ValueError(f"JSONL summary field drift: {field}")
    expected_keys = sorted(
        _finding_key(finding) for finding in findings if isinstance(finding, dict)
    )
    actual_keys = sorted(
        _finding_key(
            {
                "rule_id": record.get("template-id"),
                "protocol_version": record.get("info", {})
                .get("metadata", {})
                .get("protocol_version"),
                "algorithm": record.get("info", {}).get("metadata", {}).get("algorithm"),
                "runtime": record.get("info", {}).get("metadata", {}).get("runtime"),
                "severity": record.get("info", {}).get("severity"),
                "cwe_ids": record.get("info", {}).get("metadata", {}).get("cwe_ids"),
            }
        )
        for record in jsonl_findings
    )
    if actual_keys != expected_keys:
        raise ValueError("JSONL finding identity drift")
    return count


def _validate_rich(run_dir: Path, scanner: str, findings: list[Any]) -> None:
    """Validate Rich4 under the stable ``scan.rich.txt`` bundle filename."""
    rich = (run_dir / "scan.rich.txt").read_text(encoding="utf-8")
    if not rich.startswith("QuReddy"):
        raise ValueError("Rich output does not carry the QuReddy header")
    if scanner.upper() not in rich.upper():
        raise ValueError("Rich output does not identify the scanner")
    required_labels = (
        ("Scan identity", "Assessment", "Findings", "Run")
        if "Scan identity" in rich
        else ("Findings", "Execution")
    )
    missing_labels = [label for label in required_labels if label not in rich]
    if missing_labels:
        raise ValueError(f"Rich output missing sections: {', '.join(missing_labels)}")
    compact_rich = re.sub(r"\s+", "", rich)
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        for value in (finding.get("rule_id"), finding.get("algorithm")):
            if value is not None and not _rich_contains_value(compact_rich, value):
                raise ValueError(f"Rich output dropped finding value: {value}")


def _required_rich4_sections(canonical: dict[str, Any]) -> list[str]:
    """Require each populated evidence section, including both on mixed runs."""
    sections = ["Scan identity", "Assessment", "Findings", "Run"]
    if canonical.get("coverage"):
        sections.append("Collectors")
    evidence = canonical.get("evidence")
    if not isinstance(evidence, list):
        raise ValueError("scan.json: evidence must be a list")
    for item in evidence:
        state = item.get("observation_type") if isinstance(item, dict) else None
        if state in ("negotiated", "offered", "observed", "inferred"):
            heading = "Observed cryptography"
        elif state in ("not_offered", "not_testable", "no_response"):
            heading = "Not observed / unavailable"
        else:
            raise ValueError("scan.json: invalid evidence observation_type")
        if heading not in sections:
            sections.append(heading)
    return sections


def _validate_rich4_text(rich4: str, scanner: str, required_sections: list[str]) -> None:
    """Validate Rich4's required canonical sections and scanner identity."""
    if not rich4.startswith("QuReddy") or scanner.upper() not in rich4.upper():
        raise ValueError("Rich4 output does not identify QuReddy and the scanner")
    lines = {line.strip() for line in rich4.splitlines()}
    missing_sections = [section for section in required_sections if section not in lines]
    if missing_sections:
        raise ValueError(f"Rich4 output missing sections: {', '.join(missing_sections)}")


def _validate_migration_rich4(run_dir: Path, scanner: str, required_sections: list[str]) -> None:
    """Validate the duplicate Rich4 artifact retained by older bundles."""
    path = run_dir / "scan.rich4.txt"
    if path.is_file():
        _validate_rich4_text(path.read_text(encoding="utf-8"), scanner, required_sections)


def _markdown_has(path: Path, field: str, value: Any) -> bool:
    """Return whether one Markdown projection carries an exact field value."""
    marker = f"- {field}: {value}"
    return marker in path.read_text(encoding="utf-8")


def _validate_markdown(run_dir: Path, canonical: dict[str, Any], cbom: dict[str, Any]) -> None:
    """Validate Markdown identity and record parity against canonical JSON."""
    scan_markdown = run_dir / "scan.md"
    cbom_markdown = run_dir / "cbom.md"
    scan = canonical["scan"]
    target = canonical["target"]
    for field, value in (
        ("scan_id", scan["scan_id"]),
        ("schema_version", canonical["schema_version"]),
        ("status", scan["status"]),
        ("locator", target["locator"]),
    ):
        if not _markdown_has(scan_markdown, field, value):
            raise ValueError(f"scan.md: missing canonical {field}")
    for record in (
        *canonical.get("assets", []),
        *canonical.get("findings", []),
        *canonical.get("evidence", []),
    ):
        if (
            isinstance(record, dict)
            and record.get("id") is not None
            and not _markdown_has(scan_markdown, "id", record["id"])
        ):
            raise ValueError(f"scan.md: record identity drift: {record['id']}")
    for field in ("bomFormat", "specVersion", "serialNumber", "version"):
        value = cbom.get(field)
        if value is not None and not _markdown_has(cbom_markdown, field, value):
            raise ValueError(f"cbom.md: missing canonical {field}")
    for component in cbom.get("components", []):
        if (
            isinstance(component, dict)
            and component.get("bom-ref") is not None
            and not _markdown_has(cbom_markdown, "bom-ref", component["bom-ref"])
        ):
            raise ValueError(f"cbom.md: component identity drift: {component['bom-ref']}")


def _rich_contains_value(compact_rich: str, value: str) -> bool:
    """Match a value despite Rich wrapping a table cell between characters."""
    normalized_rich = re.sub(r"[^A-Za-z0-9]", "", compact_rich)
    normalized_value = re.sub(r"[^A-Za-z0-9]", "", value)
    if normalized_value in normalized_rich:
        return True

    # A wrapped cell can be interleaved with the next column before its
    # continuation line (for example ``AE`` + ``CWE-757`` + ``S128``). The
    # bounded gap keeps this tolerant to table layout without accepting an
    # unrelated value from the whole document.
    token_patterns: list[str] = []
    for token in value.split("-"):
        alternatives = [re.escape(token)]
        alternatives.extend(
            f"{re.escape(token[:split])}.{{0,64}}{re.escape(token[split:])}"
            for split in range(1, len(token))
        )
        token_patterns.append(f"(?:{'|'.join(alternatives)})")
    return re.search("-".join(token_patterns), compact_rich) is not None


def validate_bundle(
    run_dir: Path,
    scanner: str,
    target: str,
    sarif: Path | None = None,
    *,
    check_evidence: bool = False,
) -> str:
    """Validate all supported projections from one scan bundle."""
    missing = [name for name in _REQUIRED_ARTIFACTS if not (run_dir / name).is_file()]
    if missing:
        raise ValueError(f"missing artifacts: {', '.join(missing)}")

    canonical = _load_canonical(run_dir, scanner, target)
    scan = canonical["scan"]
    summary = canonical["summary"]
    findings = canonical["findings"]
    required_sections = _required_rich4_sections(canonical)
    validate_native(canonical)
    cbom = _validate_cbom(run_dir)
    _validate_cbom_identity(cbom, scanner, target)
    _validate_cbom_summary(cbom, scan, summary)
    _validate_markdown(run_dir, canonical, cbom)
    jsonl_count = _validate_jsonl_parity(run_dir, canonical)
    _validate_rich(run_dir, scanner, findings)
    rich_text = (run_dir / "scan.rich.txt").read_text(encoding="utf-8")
    if "Scan identity" in rich_text:
        _validate_rich4_text(rich_text, scanner, required_sections)
        validate_rich_score(rich_text, summary.get("quscore"))
    _validate_migration_rich4(run_dir, scanner, required_sections)
    sarif_count = "not-requested"
    if sarif is not None:
        sarif_count = str(_validate_sarif(sarif, findings))
    optional_artifacts = frozenset({sarif.name}) if sarif is not None else frozenset()
    _validate_manifest(run_dir, optional_artifacts)
    if check_evidence:
        errors = evidence_errors(canonical)
        if errors:
            raise ValueError("unsupported claims: " + " | ".join(errors))
    return (
        f"status={scan['status']} findings={len(findings)} "
        f"evidence={len(canonical.get('evidence', []))} "
        f"components={len(cbom.get('components', []))} "
        f"jsonl_records={jsonl_count} sarif_results={sarif_count}"
    )


def main() -> int:
    """Run the fail-closed bundle validator."""
    args = _parse_args()
    try:
        print(
            validate_bundle(
                args.run_dir,
                args.scanner,
                args.target,
                args.sarif,
                check_evidence=args.check_evidence,
            )
        )
    except (OSError, ValueError) as exc:
        print(f"FAIL {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
