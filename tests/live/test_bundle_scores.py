# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Fresh local TLS report → isolated mutations → exit codes and artifact diagnostics."""

from __future__ import annotations

import json
from pathlib import Path
from shutil import copytree

import pytest
from scripts.validate_output_bundle import validate_bundle

from tests.live.bundle_checks import check_bundle, rehash


def test_unchanged_bundle(loopback_bundle: Path) -> None:
    """An intact top grade must survive every projection."""
    summary = json.loads((loopback_bundle / "scan.json").read_bytes())["summary"]
    assert summary["quscore"]["score"] == 850
    assert summary["quscore"]["rating"] == "A+"
    result = check_bundle(loopback_bundle)
    assert result.returncode == 0, result.stderr


def test_nuclei_import_identity(loopback_bundle: Path) -> None:
    """DefectDojo groups on the matcher even when it drops metadata and the port."""
    scan = json.loads((loopback_bundle / "scan.json").read_bytes())
    expected = {row["id"]: row["finding_hash"] for row in scan["findings"]}
    lines = (loopback_bundle / "scan.nuclei.jsonl").read_bytes().splitlines()
    events = [json.loads(line) for line in lines]
    assert len(events) == len(expected) > 0
    assert {e["meta"]["qureddy:finding_id"]: e["matcher-name"] for e in events} == expected


def test_manifested_sarif(loopback_bundle: Path) -> None:
    """A SARIF report selected at scan time stays in the manifest during validation."""
    scan = json.loads((loopback_bundle / "scan.json").read_bytes())
    sarif = loopback_bundle / "scan.sarif"
    (run,) = json.loads(sarif.read_bytes())["runs"]
    props = run["properties"]
    assert props["qureddy:target.locator"] == scan["target"]["locator"]
    assert props["qureddy:assessment.locator"] == scan["target"]["locator"]
    assert props["qureddy:assessment"]["quscore"] == scan["summary"]["quscore"]["score"]
    result = validate_bundle(loopback_bundle, "tls", scan["target"]["original_input"], sarif)
    assert f"sarif_results={len(scan['findings'])}" in result


@pytest.mark.parametrize(
    ("artifact", "original", "changed", "diagnostic"),
    [
        ("scan.json", '"score": 850', '"score": 330', "scan.json"),
        ("scan.json", '"rating": "A+",', "", "scan.json"),
        ("scan.json", '"score": 850', '"score": 330, "score": 850', "duplicate JSON field"),
        ("scan.jsonl", '"score":850', '"score":850.0', "scan.jsonl"),
        ("scan.rich.txt", "850 (A+)", "330 (F)", "Rich"),
        ("scan.cdx.json", '"value": "850"', '"value": "330"', "scan.cdx.json"),
        ("scan.cdx.json", '"value": "A+"', '"value": "A"', "scan.cdx.json"),
        ("scan.md", "- quscore.score: 850", "- quscore.score: 8500", "scan.md"),
        ("scan.rich.txt", "Observed cryptography", "", "Observed cryptography"),
    ],
)
def test_rehashed_contradiction(
    loopback_bundle: Path,
    tmp_path: Path,
    artifact: str,
    original: str,
    changed: str,
    diagnostic: str,
) -> None:
    """A correct manifest must not excuse a malformed value or changed assessment."""
    bundle = copytree(loopback_bundle, tmp_path / "report")
    path = bundle / artifact
    text = path.read_text(encoding="utf-8")
    assert original in text
    path.write_text(text.replace(original, changed, 1), encoding="utf-8")
    rehash(path)
    result = check_bundle(bundle)
    assert result.returncode == 1, result.stdout
    assert result.stderr.startswith("FAIL "), result.stderr
    assert diagnostic in result.stderr, result.stderr
    assert "manifest.json" not in result.stderr
