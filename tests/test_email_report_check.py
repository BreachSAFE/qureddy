# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved delivery → offline reports → controlled mutations and independent checks."""

from __future__ import annotations

import csv
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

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
    formats = ("json", "csv", "jsonl", "nuclei", "cbom", "markdown", "rich", "rich4")
    for fmt in (*formats, "sarif", "ocsf"):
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
    entry = entries["findings.csv"]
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
    with pytest.raises(ValueError, match=r"findings\.csv|manifest\.json"):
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


@pytest.mark.parametrize("change", ["target.locator", "components", "scan.quscore_scope"])
def test_cbom_drift(reports: Path, change: str) -> None:
    path = reports / "report.cbom"
    bom = json.loads(path.read_bytes())
    if change == "components":
        bom["components"] = [{} for _ in bom["components"]]
    else:
        props = bom["metadata"]["properties"]
        next(p for p in props if p["name"] == f"qureddy:{change}")["value"] = "email://wrong.test"
    path.write_text(json.dumps(bom))
    with pytest.raises(ValueError, match=path.name) as error:
        validate_reports(reports)
    if change == "scan.quscore_scope":
        assert str(error.value) == "report.cbom: CBOM summary field drift: quscore_scope"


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


def _header(reports: Path) -> str:
    scan = json.loads((reports / "report.json").read_bytes())
    grade = scan["summary"]["quscore"]
    advice = scan["summary"]["interpretation"]["display"]["evaluation"]
    return (
        "BREACHSAFE QUANTUM THREAT EXPOSURE REPORT QuReddy "
        "EMAIL email://qureddy.test 2026-12-25 01:07 UTC · "
        f"QuReddy v{scan['scan']['scanner_version']} "
        f"EMAIL SECURITY {scan['summary']['interpretation']['headline']} "
        "Saved evidence. No domain grade. "
        f"QUSCORE™ {grade['score']} {grade['rating']} Delivery · Limited 300 850 "
        "READINESS unknown NIST INVENTORY 0, 3 "
        "RECOMMENDED ACTION Saved delivery only. No domain grade. "
        f"{advice['recommended_action']} {advice['hardening']}"
    )


def _documents(reports: Path, header: str) -> subprocess.CompletedProcess[bytes]:
    """Only the Poppler subprocess is simulated. The optional binary is absent on some hosts."""
    body = f"{header} Findings DKIM qureddy.test"
    (reports / "report.html").write_text(
        f"<html><head><style>.findings-section {{ color: red }}</style></head>"
        f"<body><p>{body}</p></body></html>",
        encoding="utf-8",
    )
    (reports / "report.pdf").write_bytes(b"%PDF-1.7\n%%EOF")
    return subprocess.CompletedProcess(["pdftotext"], 0, stdout=body.encode())


@pytest.mark.parametrize(
    ("before", "after", "diagnostic"),
    [
        ("email://qureddy.test", "email://qureddy.test.invalid", "target domain"),
        ("email://qureddy.test", "qureddy.test", "target domain"),
        (" EMAIL SECURITY", "0 EMAIL SECURITY", "scanner version"),
        (" EMAIL SECURITY", "-rc1 EMAIL SECURITY", "scanner version"),
        ("READINESS unknown", "READINESS PQC Ready", "verdict"),
        ("READINESS unknown", "READINESS Limited PQC", "verdict"),
        ("READINESS unknown", "READINESS Not Protected", "verdict"),
        ("QUSCORE™ ", "QUSCORE™ Ungraded QUSCORE™ ", "ambiguous email report grade"),
        ("QUSCORE™ ", "QUSCORE™ 0", "delivery grade"),
        ("Saved delivery only.", "Saved message only.", "delivery scope"),
        ("Saved delivery only. No domain grade.", "Saved delivery only.", "delivery scope"),
        ("READINESS unknown", "READINESS unknown READINESS quantum_vulnerable", "readiness"),
        ("0, 3", "0, 3, 5", "inventory levels"),
        ("0, 3", "0, 3 NIST INVENTORY 0, 3", "inventory levels"),
        ("0, 3", "0, 3 QUSCORE™ 98 A", "ambiguous email report grade"),
        ("0, 3", "0, 3 READINESS quantum_vulnerable", "readiness"),
    ],
)
def test_invalid_document_fields(
    reports: Path, before: str, after: str, diagnostic: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """A correct prefix or a second field cannot mask a contradictory value in either report."""
    valid = _header(reports)
    assert valid.count(before) == 1
    extracted = _documents(reports, valid.replace(before, after))
    expected = rf"(?s)report\.html: .*{diagnostic}.*report\.pdf: .*{diagnostic}"
    with patch("subprocess.run", return_value=extracted), pytest.raises(ValueError, match=expected):
        validate_reports(reports)
    assert "PASS" not in capsys.readouterr().out


def test_pdf_copy_is_optional_and_created_only_on_request(reports: Path) -> None:
    """Read the actual PDF once, independent of its optional human-readable copy."""
    extracted = _documents(reports, _header(reports))
    copy = reports / "pdf.txt"
    with patch("subprocess.run", return_value=extracted) as run:
        validate_reports(reports)
        assert not copy.exists()
        run.assert_called_once()
        assert run.call_args.args[0] == ["pdftotext", "-raw", "-", "-"]
        assert run.call_args.kwargs["input"] == (reports / "report.pdf").read_bytes()
        validate_reports(reports, save_pdf_text=True)
    assert copy.read_bytes() == extracted.stdout


def test_stale_pdf_copy_cannot_hide_a_wrong_pdf_target(reports: Path) -> None:
    """The final bytes are authoritative, even if an earlier pdf.txt still looks correct."""
    header = _header(reports)
    extracted = _documents(reports, header)
    old_copy = reports / "pdf.txt"
    old_copy.write_bytes(extracted.stdout)
    extracted.stdout = extracted.stdout.replace(b"qureddy.test", b"qureddy.test.invalid")
    with (
        patch("subprocess.run", return_value=extracted),
        pytest.raises(ValueError, match=r"report\.pdf: .*target domain.*pdf\.txt differs"),
    ):
        validate_reports(reports, save_pdf_text=True)
    assert old_copy.read_text(encoding="utf-8").startswith(header)


def test_document_failures_are_independent_and_private(reports: Path) -> None:
    """An invisible HTML target and a failed extractor must both be diagnosed."""
    header = _header(reports).replace(
        "email://qureddy.test", "<span hidden>email://qureddy.test</span>"
    )
    _documents(reports, header)
    error = subprocess.CalledProcessError(1, "pdftotext", stderr=b"private-marker")
    with (
        patch("subprocess.run", side_effect=error),
        pytest.raises(
            ValueError, match=r"(?s)report\.html: .*target.*report\.pdf: .*pdftotext"
        ) as exc,
    ):
        validate_reports(reports)
    assert "private-marker" not in str(exc.value)


def test_domain_in_findings_cannot_mask_blank_target(reports: Path) -> None:
    header = _header(reports).replace("email://qureddy.test", "")
    (reports / "report.html").write_text(f"<html>{header}<br>Findings qureddy.test</html>")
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


def _check_rejection(reports: Path, path: Path) -> None:
    if path.parent.name == "bundle":
        _refresh_entry(path)
    with pytest.raises(ValueError, match=path.name):
        validate_reports(reports)


def _refresh_entry(path: Path) -> None:
    """Recompute the digest so bundle tests reach the identity check."""
    manifest = path.parent / "manifest.json"
    data = json.loads(manifest.read_bytes())
    entry = next(item for item in data["artifacts"] if item["name"] == path.name)
    raw = path.read_bytes()
    entry.update(size=len(raw), sha256=hashlib.sha256(raw).hexdigest())
    manifest.write_text(json.dumps(data), encoding="utf-8")


@pytest.mark.parametrize(
    "artifact",
    [
        "report.json",
        "report.csv",
        "report.jsonl",
        "report.nuclei",
        "bundle/scan.json",
        "bundle/findings.csv",
        "bundle/scan.jsonl",
    ],
)
def test_duplicate_finding_id_preserves_hashes_but_fails_validation(
    reports: Path, artifact: str
) -> None:
    """Neither a correct hash nor a refreshed manifest proves finding identity."""
    first, second = json.loads((reports / "report.json").read_bytes())["findings"]
    path = reports / artifact
    raw = path.read_bytes()
    assert first["id"] != second["id"]
    assert second["id"].encode() in raw
    path.write_bytes(raw.replace(second["id"].encode(), first["id"].encode()))
    _check_rejection(reports, path)


@pytest.mark.parametrize("artifact", ["report.csv", "bundle/findings.csv"])
@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("readiness", "ready"),
        ("quscore_rating", "wrong"),
        ("quscore_score", ""),
        ("quscore_reason", "No limitation"),
        ("quscore_scope:delivery", "quscore_scope:domain"),
        ("dkim_verdict:pass", "dkim_verdict:fail"),
        ("dkim_policy:no_conflict", "dkim_policy:prohibited"),
        ("rule:email.dkim.signature", "rule:email.smtp.session"),
    ],
)
def test_wrong_csv_assessment(reports: Path, artifact: str, field: str, value: str) -> None:
    """The correct summary and IDs cannot excuse a conflicting row."""
    path = reports / artifact
    with path.open(newline="") as stream:
        rows = list(csv.reader(stream))
    if ":" in field:
        column = rows[0].index("Description")
        row = next(row for row in rows[1:] if field in row[column])
        row[column] = row[column].replace(field, value)
    else:
        rows[1][rows[0].index(field)] = value
    with path.open("w", newline="") as stream:
        csv.writer(stream).writerows(rows)
    _check_rejection(reports, path)


@pytest.mark.parametrize("artifact", ["report.jsonl", "report.nuclei", "bundle/scan.jsonl"])
@pytest.mark.parametrize("field", ["verdict", "policy"])
def test_wrong_dkim_event(reports: Path, artifact: str, field: str) -> None:
    """A changed policy or verifier outcome must fail even with a correct finding hash."""
    path = reports / artifact
    rows = [json.loads(line) for line in path.read_bytes().splitlines()]
    if path.suffix == ".nuclei":
        records = (row["meta"].get("qureddy:dkim") for row in rows)
    else:
        records = (row["info"]["metadata"].get("dkim") for row in rows[:-1])
    (dkim,) = [item for item in records if item]
    dkim[field] = "fail" if field == "verdict" else "prohibited"
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))
    _check_rejection(reports, path)


@pytest.mark.parametrize("artifact", ["report.jsonl", "bundle/scan.jsonl"])
@pytest.mark.parametrize("field", ["quscore", "quscore_reason", "effective", "axes"])
def test_wrong_summary_assessment(reports: Path, artifact: str, field: str) -> None:
    """Only the layout of interpretation fields can change in a JSONL summary."""
    path = reports / artifact
    rows = [json.loads(line) for line in path.read_bytes().splitlines()]
    if field.startswith("quscore"):
        rows[-1][field] = None
    else:
        rows[-1]["interpretation"][field] = "ready" if field == "effective" else {}
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))
    _check_rejection(reports, path)
