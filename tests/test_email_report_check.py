# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Mutate real offline reports, keeping an intact control for every case."""

from __future__ import annotations

import csv
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from scripts.check_email_order import check_orders, reverse_levels
from scripts.validate_email_reports import validate_reports
from typer.testing import CliRunner

from qureddy.cli import app

_RECEIPT = Path(__file__).parent / "fixtures/email/delivery.json"


@pytest.fixture(scope="module")
def original(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("email-check")
    args = ["scan", "email", "qureddy.test", "--evidence", str(_RECEIPT)]
    runner = CliRunner()
    for fmt in ("json", "csv", "jsonl", "nuclei", "cbom", "markdown", "rich", "rich4"):
        result = runner.invoke(app, [*args, "--format", fmt, "-o", str(root / f"report.{fmt}")])
        assert result.exit_code == 0, result.output
    detail = runner.invoke(app, [*args, "--format", "rich4", "-vvv"])
    assert detail.exit_code == 0, detail.output
    (root / "detail.rich4").write_text(detail.stdout, encoding="utf-8")
    result = runner.invoke(app, [*args, "--output-dir", str(root / "bundle")])
    assert result.exit_code == 0, result.output
    validate_reports(root)
    return root


@pytest.fixture
def reports(original: Path, tmp_path: Path) -> Path:
    return shutil.copytree(original, tmp_path / "report copies")


@pytest.mark.parametrize("change", ["lost_csv", "duplicate", "size", "digest", "run", "content"])
def test_bundle_corruption(reports: Path, change: str) -> None:
    bundle = reports / "bundle"
    path = bundle / "manifest.json"
    manifest = json.loads(path.read_bytes())
    entries = {e["name"]: e for e in manifest["artifacts"]}
    entry = entries["scan.csv"]
    artifact = bundle / entry["name"]
    if change in {"lost_csv", "duplicate"}:
        if change == "lost_csv":
            artifact.unlink()
        entry.update(entries["scan.json"])
    elif change == "size":
        entry["size"] += 1
    elif change == "digest":
        entry["sha256"] = "0" * 64
    else:
        run_id = json.loads((bundle / "scan.json").read_bytes())["scan"]["scan_id"]
        raw = (
            artifact.read_bytes().replace(run_id.encode(), b"another-run")
            if change == "run"
            else b"placeholder"
        )
        artifact.write_bytes(raw)
        entry.update(size=len(raw), sha256=hashlib.sha256(raw).hexdigest())
    path.write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match=r"scan\.csv|manifest\.json"):
        validate_reports(reports)


@pytest.mark.parametrize("change", ["rename", "swap", "short", "extra", "duplicate", "evidence"])
def test_csv_contract(reports: Path, change: str) -> None:
    path = reports / "report.csv"
    with path.open(newline="") as stream:
        rows = list(csv.reader(stream))
    if change == "rename":
        rows[0][4] = "Resource"
    elif change == "swap":
        rows[0][0], rows[0][1] = rows[0][1], rows[0][0]
    elif change == "short":
        rows[-1].pop()
    elif change == "extra":
        rows[-1].append("extra")
    elif change == "duplicate":
        rows.append(rows[-1])
    else:
        rows[-1][rows[0].index("evidence_ids")] = "wrong"
    with path.open("w", newline="") as stream:
        csv.writer(stream).writerows(rows)
    with pytest.raises(ValueError, match=r"report\.csv"):
        validate_reports(reports)


@pytest.mark.parametrize("fmt", ["rich", "rich4", "markdown", "nuclei", "jsonl"])
def test_projection_loss(reports: Path, fmt: str) -> None:
    path = reports / f"report.{fmt}"
    lines = path.read_bytes().splitlines(keepends=True)
    if fmt == "nuclei":
        path.write_bytes(b"".join([*lines, lines[0]]))
    elif fmt == "jsonl":
        path.write_bytes(lines[-1])
    else:
        path.write_text("QuReddy qureddy.test")
    with pytest.raises(ValueError, match=path.name):
        validate_reports(reports)


@pytest.mark.parametrize("change", ["target", "components"])
def test_cbom_drift(reports: Path, change: str) -> None:
    path = reports / "report.cbom"
    bom = json.loads(path.read_bytes())
    if change == "target":
        props = bom["metadata"]["properties"]
        next(p for p in props if p["name"] == "qureddy:target.locator")["value"] = (
            "email://wrong.test"
        )
    else:
        bom["components"] = [{} for _ in bom["components"]]
    path.write_text(json.dumps(bom))
    with pytest.raises(ValueError, match=path.name):
        validate_reports(reports)


def test_optimized_python_checks_digests(reports: Path) -> None:
    command = [sys.executable, "-O", "-m", "scripts.validate_email_reports", str(reports)]

    def run_check() -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(command, capture_output=True, timeout=30, check=False)  # noqa: S603 - fixed local module under the test interpreter

    result = run_check()
    assert result.returncode == 0, result.stderr
    path = reports / "bundle/manifest.json"
    obj = json.loads(path.read_bytes())
    obj["artifacts"][0]["sha256"] = "0" * 64
    path.write_text(json.dumps(obj))
    result = run_check()
    assert result.returncode == 1
    assert b"digest mismatch" in result.stderr
    assert b"PASS" not in result.stdout


@pytest.mark.parametrize("verdict", ["PQC Ready", "Limited PQC", "Not Protected", "Unknown"])
def test_document_header(reports: Path, verdict: str) -> None:
    """Changing the inventory order cannot justify either verdict on this receipt."""
    version = json.loads((reports / "report.json").read_bytes())["scan"]["scanner_version"]
    header = (
        f"QuReddy Report v{version} TARGET qureddy.test QUSCORE™ Ungraded "
        f"READINESS {verdict} NIST INVENTORY 0, 3"
    )
    body = f"{header} FINDINGS DKIM qureddy.test"
    (reports / "report.html").write_text(
        f"<html><head><style>.findings-section {{ color: red }}</style></head>"
        f"<body><p>{body}</p></body></html>"
    )
    (reports / "report.pdf").write_bytes(b"%PDF-1.7\n%%EOF")
    (reports / "pdf.txt").write_text(body)
    if verdict == "Unknown":
        validate_reports(reports)
    else:
        with pytest.raises(
            ValueError, match=r"(?s)report\.html: .*verdict.*report\.pdf: .*verdict"
        ):
            validate_reports(reports)


def test_domain_in_findings_cannot_mask_blank_target(reports: Path) -> None:
    (reports / "report.html").write_text(
        "<html>QuReddy Report v0.0.0<br>TARGET<br>QUSCORE unknown<br>FINDINGS qureddy.test</html>"
    )
    with pytest.raises(ValueError, match=r"missing target domain.*expected scanner version"):
        validate_reports(reports)


def test_swap_inventory_only(reports: Path) -> None:
    """Replay the same scan, changing only the order of its two NIST inventory entries."""
    raw = (reports / "report.cbom").read_bytes()
    original = json.loads(raw)
    alternate = json.loads(reverse_levels(raw))
    assert original != alternate
    props = original["metadata"]["properties"]
    name = "qureddy:scan.nist_quantum_security_level"
    first, second = (i for i, p in enumerate(props) if p["name"] == name)
    props[first], props[second] = props[second], props[first]
    assert original == alternate
    del props[first]
    with pytest.raises(ValueError, match="inventory levels"):
        reverse_levels(json.dumps(original).encode())


def test_replay_preserves_caller_files(reports: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A standalone replay must isolate the same legacy -html behavior as the CLI."""
    monkeypatch.chdir(reports)
    stray = reports / "-html"
    stray.write_bytes(b"keep")

    def old_converter(
        args: list[str], *, cwd: str = ".", **kwargs: object
    ) -> subprocess.CompletedProcess[bytes]:
        if args[-1] == "-html":
            (Path(cwd) / "-html").write_bytes(b"converter output")
        return subprocess.CompletedProcess(args, 0, stdout=b"")

    monkeypatch.setattr(subprocess, "run", old_converter)
    with pytest.raises(ValueError, match="no HTML"):
        check_orders(reports)
    assert stray.read_bytes() == b"keep"
