# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Check the saved delivery in check-email.sh against independent output contracts.

Standalone files come from different runs. Compare stable evidence and finding
identities across them, and require a common run ID only inside the bundle.
"""

from __future__ import annotations

import csv
import json
import re
import sys
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

from scripts.validate_output_bundle import validate_bundle, validate_cbom_file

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
type Record = dict[str, Any]
type Links = list[tuple[str, tuple[str, ...]]]


def _check(condition: bool, path: Path, message: str) -> None:
    """Keep all checks active under python -O and name the broken projection."""
    if not condition:
        raise ValueError(f"{path.name}: {message}")


def _read(path: Path) -> list[Record]:
    """Read a single JSON document or a stream of JSON lines."""
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines() if path.suffix in {".jsonl", ".nuclei"} else [text]
    try:
        rows = [json.loads(line) for line in lines]
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path.name}: invalid JSON") from exc
    _check(bool(rows) and all(isinstance(row, dict) for row in rows), path, "expected JSON objects")
    return rows


def _canonical(path: Path) -> tuple[Record, Links]:
    scan = _read(path)[0]
    target, summary = scan["target"], scan["summary"]
    _check(
        target["locator"] == _LOCATOR and target.get("port") is None, path, "wrong domain or port"
    )
    _check(
        summary["readiness"] == "unknown" and summary.get("quscore") is None,
        path,
        "unexpected grade",
    )
    _check(summary["nist_quantum_security_levels"] == [0, 3], path, "mixed inventory missing")
    findings = scan["findings"]
    links = sorted((item["finding_hash"], tuple(item["evidence_ids"])) for item in findings)
    expected = {"email.dkim.signature", "email.smtp.session"}
    _check({f["rule_id"] for f in findings} == expected, path, "missing DKIM or SMTP finding")
    _check(
        len(links) == len({key for key, _ in links}) == len(expected), path, "duplicate findings"
    )
    _check(
        sorted(ref for _, refs in links for ref in refs)
        == sorted(e["id"] for e in scan["evidence"]),
        path,
        "evidence links do not match",
    )
    return scan, links


def _csv(path: Path, expected: Links, scan_id: str | None = None) -> None:
    # The header is pinned separately from the writer. A shared constant would
    # let a writer regression silently redefine the expected schema.
    headers = next(csv.reader([_HEADERS.read_text(encoding="utf-8").strip()]))
    with path.open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream, strict=True)
        _check(reader.fieldnames == headers, path, "Prisma column names or order changed")
        rows = list(reader)
    links = []
    for row in rows:
        _check(None not in row and None not in row.values(), path, "invalid CSV row width")
        _check(
            row["target_port"] == "" and row["target_locator"] == _LOCATOR, path, "target mismatch"
        )
        _check(row["evidence_id"] == row["evidence_ids"], path, "primary evidence mismatch")
        _check(
            row["summary_readiness"] == "unknown" and not row["quscore_score"],
            path,
            "unexpected grade",
        )
        if scan_id is not None:
            _check(row["scan_id"] == scan_id, path, "scan ID differs from scan.json")
        links.append((row["finding_hash"], (row["evidence_id"],)))
    _check(sorted(links) == expected, path, "finding count, hash or evidence mismatch")


def _summary(path: Path, summary: Record, scan: Record) -> None:
    _check(
        summary.get("type") == "scan_summary" and summary["target"] == _LOCATOR,
        path,
        "missing or wrong summary",
    )
    for key in ("readiness", "finding_count", "nist_quantum_security_levels", "nist_levels"):
        _check(summary.get(key) == scan["summary"].get(key), path, f"summary mismatch for {key}")
    # JSONL omits null optional fields such as failure_category.
    fields = ("collector", "scope", "state", "reason", "failure_category", "runtime")
    expected_coverage = [tuple(item.get(k) for k in fields) for item in scan["coverage"]]
    actual_coverage = [tuple(item.get(k) for k in fields) for item in summary["coverage"]]
    _check(actual_coverage == expected_coverage, path, "coverage mismatch")


def _events(path: Path, expected: Links, scan: Record) -> None:
    events = _read(path)
    nuclei = path.suffix == ".nuclei"
    if not nuclei:
        _summary(path, events.pop(), scan)
    links = []
    prefix = "qureddy:" if nuclei else ""
    for event in events:
        meta = event["meta"] if nuclei else event["info"]["metadata"]
        digest = meta[prefix + "finding_hash"]
        if not nuclei:
            _check(event["finding_hash"] == digest, path, "inconsistent finding hash")
        _check(meta[prefix + "readiness"] == "unknown", path, "unexpected readiness")
        links.append((digest, tuple(meta[prefix + "evidence_ids"])))
    _check(sorted(links) == expected, path, "finding count, hash or evidence mismatch")


def _cbom(path: Path, scan: Record) -> list[str]:
    bom = validate_cbom_file(path)
    names = sorted(c["name"] for c in bom["components"])
    _check(names == sorted(_COMPONENTS), path, "unexpected cryptographic inventory")
    props = bom["metadata"]["properties"]
    for field, expected in (("target.locator", _LOCATOR), ("scan.readiness", "unknown")):
        values = [p["value"] for p in props if p["name"] == f"qureddy:{field}"]
        _check(values == [expected], path, f"wrong {field}")
    refs = [
        p["value"]
        for p in props
        if p["name"].startswith("qureddy:email.") and p["name"].endswith(".id")
    ]
    _check(sorted(refs) == sorted(e["id"] for e in scan["evidence"]), path, "evidence mismatch")
    return names


def _text(path: Path) -> None:
    content = " ".join(path.read_text(encoding="utf-8").split())
    for fact in (_LOCATOR, "rsa-sha256", "TLSv1.3", "X25519MLKEM768", "No domain grade"):
        _check(fact in content, path, f"missing {fact}")


def _bundle(directory: Path, expected: Links) -> None:
    actual = {p.name for p in directory.iterdir() if p.is_file()}
    difference = actual ^ (_BUNDLE | {"manifest.json"})
    _check(
        not difference,
        directory,
        f"unexpected or missing files {sorted(difference)}",
    )
    validate_bundle(directory, "email", _DOMAIN)
    path = directory / "scan.json"
    scan, links = _canonical(path)
    _check(links == expected, path, "bundle and standalone findings differ")
    _csv(directory / "scan.csv", links, scan["scan"]["scan_id"])
    _events(directory / "scan.jsonl", links, scan)
    _text(directory / "scan.rich.txt")


class _VisibleText(HTMLParser):
    """Read report text without relying on CSS classes or element nesting."""

    def __init__(self) -> None:
        super().__init__()
        self.parts: list[str] = []

    def handle_data(self, data: str) -> None:
        if self.lasttag not in {"script", "style", "title"}:
            self.parts.append(data)


def _document_errors(text: str, version: str) -> list[str]:
    """The fixture is ungraded. Seeing the domain among findings cannot fill a blank card."""
    visible = " ".join(text.casefold().split())
    header = visible.partition("findings")[0]
    errors = []
    if not re.search(r"\btarget\s*:?\s*(?:email://)?qureddy\.test\b", header):
        errors.append("missing target domain in header")
    if not re.search(rf"(?<![.0-9]){re.escape(version)}(?![.0-9])", header):
        errors.append(f"expected scanner version {version}")
    if any(label in header for label in ("pqc ready", "limited pqc", "not protected")):
        errors.append("converter assigned a verdict to an ungraded delivery")
    if not re.search(r"\bquscore(?:™|tm)?\s+ungraded\b", header):
        errors.append("missing ungraded status")
    if not re.search(r"\breadiness\s+unknown\b", header):
        errors.append("missing unknown readiness")
    if not re.search(r"\bnist inventory\s+0,\s*3\b", header):
        errors.append("missing inventory levels")
    return errors


def _documents(root: Path, scan: Record) -> None:
    """Check both final reports before accepting either converter verdict (#1590)."""
    documents = {}
    if (path := root / "report.html").exists():
        html = path.read_text(encoding="utf-8")
        _check("<html" in html.lower(), path, "missing HTML document")
        parser = _VisibleText()
        parser.feed(html)
        parser.close()
        documents[path.name] = " ".join(parser.parts)
    if (path := root / "report.pdf").exists():
        pdf = path.read_bytes()
        _check(pdf.startswith(b"%PDF-") and pdf.rstrip().endswith(b"%%EOF"), path, "invalid PDF")
        _check((root / "pdf.txt").is_file(), path, "missing extracted PDF text")
        documents[path.name] = (root / "pdf.txt").read_text(encoding="utf-8")
    failures = []
    for name, text in documents.items():
        errors = _document_errors(text, scan["scan"]["scanner_version"])
        if errors:
            failures.append(f"{name}: {', '.join(errors)}")
    if failures:
        raise ValueError("External converter (#1590)\n" + "\n".join(failures))


def validate_reports(root: Path) -> None:
    """Check all delivery projections before announcing success."""
    scan, expected = _canonical(root / "report.json")
    _csv(root / "report.csv", expected)
    _events(root / "report.nuclei", expected, scan)
    _events(root / "report.jsonl", expected, scan)
    names = _cbom(root / "report.cbom", scan)
    for report in ("report.rich4", "report.rich", "detail.rich4", "report.markdown"):
        _text(root / report)
    _bundle(root / "bundle", expected)
    print(f"PASS  140 CSV columns. {len(expected)} findings match JSON, JSONL, CSV and Nuclei.")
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
    _documents(root, scan)


if __name__ == "__main__":
    try:
        validate_reports(Path(sys.argv[1]))
    except (OSError, ValueError, KeyError, TypeError, csv.Error) as error:
        print(f"FAIL  {error}", file=sys.stderr)
        sys.exit(1)
