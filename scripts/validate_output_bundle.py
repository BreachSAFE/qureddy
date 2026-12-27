#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Validate the correlated output bundle emitted by one QuReddy scan.

Public scan evidence → canonical JSON → JSONL, Rich4, Markdown, CBOM and optional SARIF.
This validator checks the machine contracts, the visible Rich contract, and
the independent CycloneDX 1.7 oracle without re-scanning or re-interpreting
the endpoint. An optional SARIF artifact may come from the bundle or a sidecar.
"""

from __future__ import annotations

import argparse
import re
import sys
from hashlib import sha256
from pathlib import Path
from typing import Any

# Direct script invocation needs the checkout root for both local imports.
sys.path.insert(0, str(REPOSITORY_ROOT := Path(__file__).resolve().parents[1]))

from scripts.bundle_json import read_object, same_json, validated_scan
from scripts.validate_bundle_jsonl import validate_event_certificates, validate_jsonl_parity
from scripts.validate_bundle_scores import (
    validate_dns_sarif,
    validate_markdown_scores,
    validate_scores,
)
from scripts.validate_score_cbom import validate_cbom_scores
from scripts.validate_score_rich import validate_rich_scores
from scripts.validate_signature_exposure import (
    validate_sarif_signatures,
    validate_signature_exposure,
)
from tests.conformance.harness import official_errors, semantic_errors

from qureddy.core.errors import CbomError
from qureddy.output.cbom_semantics import validate_cbom_semantics

_REQUIRED_ARTIFACTS = (
    "scan.json",
    "scan.cdx.json",
    "scan.jsonl",
    "scan.rich.txt",
    "scan.md",
    "cbom.md",
    "manifest.json",
)


def _parse_args() -> argparse.Namespace:
    """Parse one output-bundle validation request."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-dir", required=True, type=Path)
    parser.add_argument("--scanner", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument(
        "--sarif",
        type=Path,
        help="Validate the bundled SARIF 2.1.0 report or a separately supplied sidecar.",
    )
    return parser.parse_args()


def _read_json(path: Path) -> dict[str, Any]:
    """Read one JSON object and fail with an artifact-specific message."""
    return read_object(path.read_bytes(), path.name)


def _validate_manifest(run_dir: Path, sarif: Path | None = None) -> None:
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
        path.name for path in run_dir.iterdir() if path.is_file() and path.name != "manifest.json"
    }
    # Only an explicitly supplied, unlisted sidecar can sit outside the manifest.
    if sarif and sarif.name not in listed and sarif.parent.resolve() == run_dir.resolve():
        present.discard(sarif.name)
    if listed != present or not expected <= listed:
        raise ValueError(f"manifest.json: artifact list does not match bundle: {listed ^ present}")


def _validate_sarif(path: Path, canonical: dict[str, Any]) -> int:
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
        validate_sarif_signatures(run, canonical["summary"])
        results = run.get("results", [])
        if not isinstance(results, list):
            raise ValueError("SARIF run results must be an array")
        result_count += len(results)
        for result in results:
            if not isinstance(result, dict) or not isinstance(result.get("ruleId"), str):
                raise ValueError("SARIF result is missing ruleId")
            result_rule_ids.append(result["ruleId"])
    if canonical["scan"]["scanner_name"] == "dns":
        validate_dns_sarif(runs, canonical)
    expected_rule_ids = sorted(
        item["rule_id"] for item in canonical["findings"] if isinstance(item, dict)
    )
    if sorted(result_rule_ids) != expected_rule_ids:
        raise ValueError("SARIF finding identity drift")
    properties = (row.get("properties", {}) for run in runs for row in run.get("results", []))
    validate_event_certificates(path.name, canonical, properties)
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


def validate_cbom_file(path: Path) -> dict[str, Any]:
    """Validate CBOM bytes with the pinned schema and semantic oracle."""
    cbom = _read_json(path)
    errors = official_errors(cbom) or semantic_errors(cbom)
    if errors:
        raise ValueError(f"{path.name}: {' | '.join(errors)}")
    # The pinned schema cannot enforce document-wide IDs or resolve graph edges.
    try:
        validate_cbom_semantics(cbom)
    except CbomError as exc:
        raise ValueError(f"{path.name}: {exc}") from exc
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


def _validate_tls_timing(cbom: dict[str, Any], canonical: dict[str, Any]) -> None:
    """Reproducible CBOMs must omit run and sweep timings, others must match JSON."""
    per_run = bool(_cbom_property_values(cbom, "qureddy:scan.id"))
    for key in ("duration_ms", "total_attempts"):
        expected = [str(canonical["scan"].get(key))] if per_run else []
        if _cbom_property_values(cbom, f"qureddy:scan.{key}") != expected:
            raise ValueError(f"scan.cdx.json: missing or inconsistent TLS {key}")
    receipts = _cbom_property_values(cbom, "qureddy:scan.coverage")
    actual = [read_object(value, "scan.cdx.json coverage") for value in receipts]
    expected_timings = _sweep_timings(canonical.get("coverage", [])) if per_run else []
    if not same_json(_sweep_timings(actual), expected_timings):
        raise ValueError("scan.cdx.json: inconsistent TLS sweep durations")


def _sweep_timings(receipts: list[dict[str, Any]]) -> list[tuple[str, str, int]]:
    """CBOM properties have no ordering. Match elapsed times by runtime and scope."""
    return sorted(
        (row["runtime"], row["scope"], row["duration_ms"])
        for row in receipts
        if "duration_ms" in row
    )


def _validate_cbom_summary(
    cbom: dict[str, Any], scan: dict[str, Any], summary: dict[str, Any]
) -> None:
    """Reject CBOM summary properties that contradict canonical scan JSON (#922)."""
    fields = {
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
    for basis in ("negotiated", "best_offered", "floor"):
        level = (summary.get("nist_levels") or {}).get(basis)
        fields[f"nist_levels.{basis}"] = (f"qureddy:scan.nist.{basis}", [level])
    for field, (property_name, expected_values) in fields.items():
        actual_values = _cbom_property_values(cbom, property_name)
        if not expected_values or expected_values == [None]:
            if actual_values:
                raise ValueError(f"CBOM summary field drift: {field}")
            continue
        expected = [str(value) for value in expected_values]
        if actual_values != expected:
            raise ValueError(f"CBOM summary field drift: {field}")


def _validate_rich(rich: str, scanner: str, findings: list[Any]) -> None:
    """Validate Rich4 under the stable ``scan.rich.txt`` bundle filename."""
    if not rich.startswith("QuReddy"):
        raise ValueError("Rich output does not carry the QuReddy header")
    if scanner.upper() not in rich.upper():
        raise ValueError("Rich output does not identify the scanner")
    if "Scan identity" not in rich and ("Findings" not in rich or "Execution" not in rich):
        raise ValueError("Rich output missing Findings or Execution")
    compact_rich = re.sub(r"\s+", "", rich)
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        for value in (finding.get("rule_id"), finding.get("algorithm")):
            if value is not None and not _rich_contains_value(compact_rich, value):
                raise ValueError(f"Rich output dropped finding value: {value}")


def _has_observations(canonical: dict[str, Any]) -> bool:
    """A failed attempt or a DNS policy alone does not fill a cryptography table."""
    policy = canonical["target"].get("scheme") in {"email", "dns"}
    for row in canonical.get("evidence", []):
        if row.get("observation_type") not in {"observed", "negotiated", "offered", "inferred"}:
            continue
        if not policy or any(
            row.get(key) for key in ("algorithm", "cipher_suite", "negotiated_group")
        ):
            return True
    return False


def _validate_rich4_text(rich4: str, scanner: str, canonical: dict[str, Any]) -> None:
    """Validate populated sections and the visible assessment even for ungraded scans."""
    required_sections = ["Scan identity", "Assessment", "Run"]
    if scanner == "dns":
        required_sections.append("DNS observations")
    if scanner != "dns" or canonical["findings"]:
        required_sections.append("Findings")
    if _has_observations(canonical):
        required_sections.append("Observed cryptography")
    if canonical.get("coverage"):
        required_sections.append("Collectors")
    if not rich4.startswith("QuReddy") or scanner.upper() not in rich4.upper():
        raise ValueError("Rich4 output does not identify QuReddy and the scanner")
    missing_sections = [section for section in required_sections if section not in rich4]
    if missing_sections:
        raise ValueError(f"Rich4 output missing sections: {', '.join(missing_sections)}")
    validate_rich_scores(rich4, canonical["summary"])


def _validate_reports(run_dir: Path, scanner: str, canonical: dict[str, Any]) -> None:
    """Check the stable report and the additional Rich4 file in migration bundles."""
    rich = (run_dir / "scan.rich.txt").read_text(encoding="utf-8")
    _validate_rich(rich, scanner, canonical["findings"])
    migration = run_dir / "scan.rich4.txt"
    if "Scan identity" in rich or not migration.is_file():
        _validate_rich4_text(rich, scanner, canonical)
    if migration.is_file():
        _validate_rich4_text(migration.read_text(encoding="utf-8"), scanner, canonical)


def _markdown_has(text: str, field: str, value: Any) -> bool:
    """Return whether one Markdown projection carries an exact field value."""
    marker = f"- {field}: {value}"
    return marker in text


def _validate_markdown(run_dir: Path, canonical: dict[str, Any], cbom: dict[str, Any]) -> None:
    """Validate Markdown identity and record parity against canonical JSON."""
    scan_markdown = (run_dir / "scan.md").read_text(encoding="utf-8")
    validate_markdown_scores(scan_markdown, canonical["summary"])
    cbom_markdown = (run_dir / "cbom.md").read_text(encoding="utf-8")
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


def validate_bundle(run_dir: Path, scanner: str, target: str, sarif: Path | None = None) -> str:
    """Validate all supported projections from one scan bundle."""
    missing = [name for name in _REQUIRED_ARTIFACTS if not (run_dir / name).is_file()]
    if missing:
        raise ValueError(f"missing artifacts: {', '.join(missing)}")

    canonical = _load_canonical(run_dir, scanner, target)
    result = validated_scan(canonical)
    scan = canonical["scan"]
    summary = canonical["summary"]
    validate_scores(canonical)
    cbom = validate_cbom_file(run_dir / "scan.cdx.json")
    _validate_cbom_identity(cbom, scanner, target)
    _validate_cbom_summary(cbom, scan, summary)
    if scanner == "tls":
        _validate_tls_timing(cbom, canonical)
    validate_cbom_scores(cbom, canonical)
    validate_signature_exposure(cbom, canonical)
    _validate_markdown(run_dir, canonical, cbom)
    jsonl_count = validate_jsonl_parity(run_dir, canonical, result)
    _validate_reports(run_dir, scanner, canonical)
    sarif_count = "not-requested"
    bundled = run_dir / "scan.sarif"
    if sarif is not None or bundled.is_file():
        sarif_count = str(_validate_sarif(sarif or bundled, canonical))
    _validate_manifest(run_dir, sarif)
    return (
        f"status={scan['status']} findings={len(canonical['findings'])} "
        f"evidence={len(canonical.get('evidence', []))} "
        f"components={len(cbom.get('components', []))} "
        f"jsonl_records={jsonl_count} sarif_results={sarif_count}"
    )


def main() -> int:
    """Run the fail-closed bundle validator."""
    args = _parse_args()
    try:
        print(validate_bundle(args.run_dir, args.scanner, args.target, args.sarif))
    except (OSError, ValueError) as exc:
        print(f"FAIL {exc}", file=sys.stderr)
        return 1
    except AttributeError, KeyError, TypeError:
        print("FAIL malformed bundle record", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
