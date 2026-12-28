# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Check the saved delivery in check-email.sh against independent output contracts.

HTML nodes and PDF bytes → independently checked report fields → optional text copy.

Standalone files come from different runs. Compare stable evidence and finding
identities across them, and require a common run ID only inside the bundle.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from scripts.validate_email_projections import (
    Record,
    check_cbom_evidence,
    check_csv_assessment,
    check_ocsf,
    check_sarif,
    check_text_grade,
    checked_delivery,
    document_grade_errors,
    event_link,
)
from scripts.validate_email_projections import check as _check
from scripts.validate_output_bundle import validate_bundle, validate_cbom_file
from scripts.validate_score_cbom import validate_cbom_scores
from scripts.validate_signature_exposure import validate_signature_exposure

from qureddy.output.email_document import validate_report_header, visible_html_text

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult

_DOMAIN = "qureddy.test"
_LOCATOR = f"email://{_DOMAIN}"
_HEADERS = Path(__file__).resolve().parents[1] / "tests/fixtures/email/prisma-headers.csv"
_BUNDLE = {
    "scan.json",
    "scan.csv",
    "scan.cdx.json",
    "scan.jsonl",
    "scan.rich.txt",
    "scan.md",
    "cbom.md",
}
_COMPONENTS = {
    "AES-256-GCM",
    "SHA-384",
    "TLSv1.3",
    "X25519MLKEM768",
    "rsa-sha256",
    "RSA-2048 DKIM delivery._domainkey.qureddy.test",
}
type Links = list[tuple[str, str, tuple[str, ...]]]


def _read(path: Path) -> list[Record]:
    """Read a single JSON document or a stream of JSON lines."""
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines() if path.suffix in {".jsonl", ".nuclei", ".ocsf"} else [text]
    try:
        rows = [json.loads(line) for line in lines]
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path.name}: invalid JSON") from exc
    _check(bool(rows) and all(isinstance(row, dict) for row in rows), path, "expected JSON objects")
    return rows


def _canonical(path: Path) -> tuple[Record, Links, ScanResult]:
    scan = _read(path)[0]
    target, summary = scan["target"], scan["summary"]
    _check(
        target["locator"] == _LOCATOR and target.get("port") is None, path, "wrong domain or port"
    )
    _check(summary["readiness"] == "unknown", path, "unexpected domain readiness")
    result = checked_delivery(path, scan)
    _check(summary["nist_quantum_security_levels"] == [0, 3], path, "mixed inventory missing")
    findings = scan["findings"]
    links = [
        (item["finding_hash"], item.get("id"), tuple(item["evidence_ids"])) for item in findings
    ]
    expected = {"email.dkim.signature", "email.smtp.session"}
    _check({f["rule_id"] for f in findings} == expected, path, "missing DKIM or SMTP finding")
    _check(
        summary.get("finding_count") == len(links) == len(expected),
        path,
        "wrong finding count",
    )
    _check(
        sorted(ref for _, _, refs in links for ref in refs)
        == sorted(e["id"] for e in scan["evidence"]),
        path,
        "evidence links do not match",
    )
    return scan, _unique_links(path, links), result


def _unique_links(path: Path, links: Links) -> Links:
    """A repeated finding ID can merge different observations in an importer."""
    for index, label in enumerate(("hash", "ID")):
        values = [item[index] for item in links]
        _check(
            all(isinstance(v, str) and v.strip() for v in values), path, f"missing finding {label}"
        )
        _check(len(set(values)) == len(links), path, f"duplicate finding {label}")
    return sorted(links)


def _csv(
    path: Path, expected: Links, scan: Record, metadata: Record, *, bundled: bool = False
) -> None:
    # The header is pinned separately from the writer. A shared constant would
    # let a writer regression silently redefine the expected schema.
    headers = next(csv.reader([_HEADERS.read_text(encoding="utf-8").strip()]))
    with path.open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream, strict=True)
        _check(reader.fieldnames == headers, path, "Prisma column names or order changed")
        rows = list(reader)
    links: Links = []
    findings = {f["finding_hash"]: f for f in scan["findings"]}
    for row in rows:
        _check(None not in row and None not in row.values(), path, "invalid CSV row width")
        _check(
            row["target_port"] == "" and row["target_locator"] == _LOCATOR, path, "target mismatch"
        )
        _check(row["evidence_id"] == row["evidence_ids"], path, "primary evidence mismatch")
        if bundled:
            _check(row["scan_id"] == scan["scan"]["scan_id"], path, "scan ID mismatch")
        _check(row["finding_hash"] in findings, path, "unrecognized finding hash")
        check_csv_assessment(path, row, findings[row["finding_hash"]], scan["summary"], metadata)
        links.append((row["finding_hash"], row["finding_id"], (row["evidence_id"],)))
    _check(_unique_links(path, links) == expected, path, "finding ID, hash or evidence mismatch")


def _coverage_rows(rows: list[Record]) -> list[tuple[object, ...]]:
    """JSONL omits null optional fields such as failure_category."""
    fields = ("collector", "scope", "state", "reason", "failure_category", "runtime")
    return [tuple(item.get(k) for k in fields) for item in rows]


def _summary(path: Path, summary: Record, scan: Record) -> None:
    _check(
        summary.get("type") == "scan_summary" and summary["target"] == _LOCATOR,
        path,
        "missing or wrong summary",
    )
    # Native JSONL flattens display into interpretation. Preserve every other field,
    # including the difference between an absent score and an invented one.
    expected: Record = {
        "quscore": None,
        "nist_levels": None,
        **scan["summary"],
        "status": scan["scan"]["status"],
        "scanner": scan["scan"]["scanner_name"],
        "scanner_version": scan["scan"]["scanner_version"],
        "schema_version": scan["schema_version"],
        "email_evidence": scan["evidence"],
    }
    interpretation = dict(expected["interpretation"])
    display = interpretation.pop("display")
    expected["interpretation"] = interpretation | display
    for key, value in expected.items():
        _check(summary.get(key) == value, path, f"summary mismatch for {key}")
    coverage = summary.get("coverage")
    if not isinstance(coverage, list) or not all(isinstance(row, dict) for row in coverage):
        raise ValueError(f"{path.name}: expected coverage records")
    _check(_coverage_rows(coverage) == _coverage_rows(scan["coverage"]), path, "coverage mismatch")


def _events(path: Path, expected: Links, scan: Record, metadata: Record) -> None:
    events = _read(path)
    run = None
    if path.suffix == ".jsonl":
        summary = events.pop()
        _summary(path, summary, scan)
        # Other formats come from separate invocations. Match this stream's own run.
        run = summary.get("scan_id")
    findings = {f["finding_hash"]: f for f in scan["findings"]}
    links = [event_link(path, event, findings, scan, run, metadata) for event in events]
    _check(_unique_links(path, links) == expected, path, "finding ID, hash or evidence mismatch")


def _cbom(path: Path, scan: Record) -> list[str]:
    bom = validate_cbom_file(path)
    names = sorted(c["name"] for c in bom["components"])
    _check(names == sorted(_COMPONENTS), path, "unexpected cryptographic inventory")
    props = bom["metadata"]["properties"]
    for field, expected in (("target.locator", _LOCATOR), ("scan.readiness", "unknown")):
        values = [p["value"] for p in props if p["name"] == f"qureddy:{field}"]
        _check(values == [expected], path, f"wrong {field}")
    try:
        validate_cbom_scores(bom, scan)
    except ValueError as exc:
        detail = str(exc).removeprefix("scan.cdx.json: ")
        raise ValueError(f"{path.name}: {detail}") from exc
    check_cbom_evidence(path, props, scan["evidence"])
    validate_signature_exposure(bom, scan, source=path.name)
    return names


def _text(path: Path, metadata: Record) -> None:
    text = path.read_text(encoding="utf-8")
    content = " ".join(text.split())
    for fact in (_LOCATOR, "rsa-sha256", "TLSv1.3", "X25519MLKEM768", "No domain grade"):
        _check(fact in content, path, f"missing {fact}")
    check_text_grade(path, text, metadata)


def _bundle(directory: Path, expected: Links, metadata: Record) -> None:
    actual = {p.name for p in directory.iterdir() if p.is_file()}
    difference = actual ^ (_BUNDLE | {"manifest.json"})
    _check(
        not difference,
        directory,
        f"unexpected or missing files {sorted(difference)}",
    )
    validate_bundle(directory, "email", _DOMAIN)
    path = directory / "scan.json"
    scan, links, result = _canonical(path)
    bundle_score = result.summary.quscore_metadata()
    _check(bundle_score == metadata, path, "bundle and standalone QuScore differ")
    _check(links == expected, path, "bundle and standalone findings differ")
    _csv(directory / "scan.csv", links, scan, metadata, bundled=True)
    _events(directory / "scan.jsonl", links, scan, metadata)
    # validate_bundle already checked the schema, manifest and scores.
    cbom = directory / "scan.cdx.json"
    props = _read(cbom)[0]["metadata"]["properties"]
    check_cbom_evidence(cbom, props, scan["evidence"])
    _text(directory / "scan.rich.txt", metadata)
    _text(directory / "scan.md", metadata)


_CARD_LABEL = re.compile(
    r"(?<!\S)(QuReddy Report|TARGET|QUSCORE™|READINESS|NIST INVENTORY|RECOMMENDED ACTION)(?!\S)"
)
_CARD_END = re.compile(r"(?<!\S)(?:CWE EXPOSURE|HIGHEST SEVERITY|FINDINGS)\b", re.IGNORECASE)


def _card_fields(header: str) -> dict[str, list[str]]:
    """Read whole field values in either PDF column order, retaining duplicate labels."""
    # Only the time and run ID vary between the fixture's separate exports.
    header = re.sub(r"(?<!\S)\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC(?!\S)", "", header)
    header = re.sub(r"(?<!\S)qr-scan-email-\S+", "", header)
    prefix, *columns = _CARD_LABEL.split(header)
    fields: dict[str, list[str]] = {"brand": [prefix.strip()]}
    for label, value in zip(columns[::2], columns[1::2], strict=True):
        fields.setdefault(label, []).append(value.strip())
    return fields


def _document_errors(text: str, result: ScanResult) -> list[str]:
    """Check the delivery fixture independently of the production renderer (#1590)."""
    visible = " ".join(text.partition("\f")[0].split())
    header = _CARD_END.split(visible, maxsplit=1)[0]
    fields = _card_fields(header)
    version = result.scan.scanner_version
    expected = (
        ("TARGET", _LOCATOR, "missing target domain in header or incorrect locator"),
        ("QuReddy Report", f"v{version}", f"expected scanner version {version}"),
        ("READINESS", "unknown", "missing or contradictory unknown readiness"),
        ("NIST INVENTORY", "0, 3", "expected inventory levels 0, 3"),
    )
    errors = [message for label, value, message in expected if fields.get(label) != [value]]
    errors.extend(document_grade_errors(fields, result))
    if fields["brand"] not in ([""], ["BREACHSAFE"]):
        errors.append("unexpected report heading")
    before_findings = visible.partition(" FINDINGS")[0]
    if re.search(r"(?i)\b(?:pqc\s*ready|limited\s*pqc|not\s*protected)\b", before_findings):
        errors.append("converter assigned a domain verdict")
    if _CARD_LABEL.search(before_findings[len(header) :]):
        errors.append("unexpected repeated report field")
    if not errors:
        validate_report_header(result, text)
    return errors


def _html_text(path: Path) -> str:
    """Share DOM visibility rules only. The fixture owns its own field checks."""
    html = path.read_text(encoding="utf-8")
    if "<html" not in html.lower():
        raise ValueError("missing HTML document")
    return visible_html_text(html)


def _pdf_text(path: Path) -> str:
    """Extract the actual PDF, never trusting a text copy as proof of its contents."""
    pdf = path.read_bytes()
    if not pdf.startswith(b"%PDF-") or not pdf.rstrip().endswith(b"%%EOF"):
        raise ValueError("invalid PDF")
    try:
        process = subprocess.run(
            ["pdftotext", "-raw", "-", "-"],  # noqa: S607 -- installed Poppler
            input=pdf,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=45,
            check=True,
        )
        return process.stdout.decode("utf-8")
    except OSError, subprocess.SubprocessError, UnicodeError:
        raise ValueError("could not extract report text with pdftotext") from None


def _pdf_copy_errors(path: Path, text: str, *, save: bool) -> list[str]:
    """Leave standalone verification read-only and never overwrite an existing text copy."""
    if path.exists():
        if path.read_text(encoding="utf-8").split() != text.split():
            return ["pdf.txt differs from the PDF"]
    elif save:
        with path.open("x", encoding="utf-8") as stream:
            stream.write(text)
    return []


def _documents(root: Path, result: ScanResult, *, save_pdf_text: bool = False) -> None:
    """Check each present report and collect failures from both before returning."""
    failures = []
    for name in ("report.html", "report.pdf"):
        path = root / name
        if not path.exists():
            continue
        try:
            text = _html_text(path) if path.suffix == ".html" else _pdf_text(path)
            errors = _document_errors(text, result)
            if path.suffix == ".pdf":
                errors.extend(_pdf_copy_errors(root / "pdf.txt", text, save=save_pdf_text))
        except OSError, UnicodeError:
            errors = ["cannot read or write report files"]
        except (ValueError, RuntimeError) as exc:
            errors = [str(exc)]
        if errors:
            failures.append(f"{name}: {', '.join(errors)}")
    if failures:
        raise ValueError("External converter (#1590)\n" + "\n".join(failures))


def validate_reports(root: Path, *, save_pdf_text: bool = False) -> None:
    """Check all delivery projections before announcing success."""
    scan, expected, result = _canonical(root / "report.json")
    metadata = result.summary.quscore_metadata()
    _csv(root / "report.csv", expected, scan, metadata)
    _events(root / "report.nuclei", expected, scan, metadata)
    _events(root / "report.jsonl", expected, scan, metadata)
    sarif, ocsf = root / "report.sarif", root / "report.ocsf"
    check_sarif(sarif, _read(sarif)[0], scan, metadata)
    check_ocsf(ocsf, _read(ocsf), scan, metadata)
    names = _cbom(root / "report.cbom", scan)
    for report in ("report.rich4", "report.rich", "detail.rich4", "report.markdown"):
        _text(root / report, metadata)
    _bundle(root / "bundle", expected, metadata)
    _documents(root, result, save_pdf_text=save_pdf_text)
    print(f"PASS  140 CSV columns. {len(expected)} findings match JSON, JSONL, CSV and Nuclei.")
    print("PASS  SARIF and OCSF findings and scoped QuScore match JSON.")
    print(
        "PASS  Bundle files, sizes, checksums and correlations verified for",
        ", ".join(sorted(_BUNDLE)),
    )
    print(f"\nCBOM inventory ({len(names)} components)")
    for name in names:
        print(f"  {name}")
    print("\nCoverage")
    for item in scan["coverage"]:
        print(f"  {item['collector']:<15} {item['scope']:<17} {item['state']:<10} {item['reason']}")
    print("QuScore  ", scan["summary"]["quscore_reason"], flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Validate the offline email delivery reports.")
    parser.add_argument("root", type=Path)
    parser.add_argument(
        "--save-pdf-text", action="store_true", help="Keep a copy of extracted PDF text."
    )
    args = parser.parse_args()
    try:
        validate_reports(args.root, save_pdf_text=args.save_pdf_text)
    except (OSError, ValueError, KeyError, TypeError, csv.Error) as error:
        print(f"FAIL  {error}", file=sys.stderr)
        sys.exit(1)
