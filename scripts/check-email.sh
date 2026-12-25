#!/bin/sh
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Run once from a checkout with the locked dev environment already installed.
# No package installation, image build, account access or remote scan.
set -eu
umask 077
cd "$(dirname "$0")/.."
export PATH="$PWD/.venv/bin:$PATH"
export PYTHONPATH="$PWD/src"
export UV_OFFLINE=1
if [ ! -x .venv/bin/qureddy ] || [ ! -x .venv/bin/python ]; then
  echo "Prepare the locked development environment first." >&2
  exit 3
fi
out=$(mktemp -d "${TMPDIR:-/tmp}/qureddy-email.XXXXXXXX")
warnings=0
finish_email_check() {
  status=$?
  if [ "$status" -ne 0 ]; then
    printf '\nFAIL  Email checks exited with status %s.\n' "$status" >&2
  elif [ "$warnings" -gt 0 ]; then
    printf '\nPASS WITH WARNINGS  Offline checks passed. %d converter warnings.\n' "$warnings"
  else
    printf '\nPASS  Offline email checks completed.\n'
  fi
  printf 'Report copies retained in %s\n' "$out"
}
trap finish_email_check EXIT
receipt=$PWD/tests/fixtures/email/delivery.json
export PYTHONDONTWRITEBYTECODE=1
failed=0
printf '\nFocused tests for email and shared outputs\n'
.venv/bin/python -m pytest -q -o addopts='' tests/test_email*.py tests/test_csv_prisma.py \
  tests/test_cli/test_render.py tests/test_cli/test_output_ergonomics.py \
  tests/test_nuclei_jsonl.py tests/test_jsonl.py tests/test_cli_package_imports.py || failed=1

qureddy scan email --help > "$out/help.txt"
grep -q -- '--output-dir' "$out/help.txt" || {
  printf 'FAIL  Email help is missing --output-dir.\n' >&2
  exit 1
}
render_email() {
  qureddy scan email qureddy.test --evidence "$receipt" "$@"
}
printf '\nSaved delivery from qureddy.test  (Rich4 -vvv)\n'
# Print the saved text without a pipeline that could hide a failed CLI exit.
render_email --format rich4 -vvv > "$out/detail.rich4"
cat "$out/detail.rich4"
grep -q 'qureddy.test' "$out/detail.rich4" || {
  printf 'FAIL  Verbose Rich output is missing the fixture domain.\n' >&2
  exit 1
}

printf '\nFile exports\n'
for fmt in rich4 rich json jsonl cbom markdown csv nuclei html pdf; do
  case "$fmt" in
    html|pdf)
      if ! command -v breachsafe-pdf >/dev/null 2>&1; then
        printf 'NOT RUN %s requires breachsafe-pdf on PATH\n' "$fmt" >&2
        failed=1
        continue
      fi ;;
  esac
  rc=0
  render_email --format "$fmt" -o "$out/report.$fmt" >"$out/$fmt.stdout" 2>"$out/$fmt.stderr" || rc=$?
  if [ "$rc" -ne 0 ]; then
    printf 'FAIL  %s exited with status %s\n' "$fmt" "$rc" >&2
    failed=1
  elif [ ! -s "$out/report.$fmt" ] || [ -s "$out/$fmt.stdout" ]; then
    printf 'FAIL  %s expected a nonempty file and empty stdout\n' "$fmt" >&2
    failed=1
  else
    printf 'Wrote %-10s %8d bytes\n' "$fmt" "$(wc -c < "$out/report.$fmt")"
  fi
  cat "$out/$fmt.stderr" >&2
done
printf '\nBundle and input checks\n'
render_email --output-dir "$out/bundle"
printf 'previous report' > "$out/existing"
printf '{"private-marker":' > "$out/invalid.json"
rc=0
qureddy scan email qureddy.test --evidence "$out/invalid.json" -o "$out/existing" \
  >"$out/invalid.stdout" 2>"$out/invalid.stderr" || rc=$?
if [ "$rc" -ne 4 ] || [ -s "$out/invalid.stdout" ] || [ "$(cat "$out/existing")" != 'previous report' ] ||
  grep -q 'private-marker' "$out/invalid.stderr"; then
  printf 'FAIL  Invalid input must exit 4, protect receipt data and preserve the previous file (exit %s).\n' "$rc" >&2
  exit 1
fi
printf 'PASS  Invalid receipt rejected with exit 4. Previous file preserved and diagnostics redacted.\n'

.venv/bin/python - "$out" <<'PY'
import csv
import hashlib
import json
import sys
from pathlib import Path

root = Path(sys.argv[1])
scan = json.loads((root / "report.json").read_bytes())
assert scan["target"]["locator"] == "email://qureddy.test", "Unexpected email target"
assert scan["target"]["port"] is None, "Email target contains a port"
assert scan["summary"].get("quscore") is None, "A single receipt cannot grade a domain"
assert scan["summary"]["readiness"] == "unknown", "Expected unknown domain readiness"
findings = sorted(item["finding_hash"] for item in scan["findings"])
assert len(findings) == len(set(findings)) == 2, "Expected two distinct JSON findings"
with (root / "report.csv").open(encoding="utf-8", newline="") as stream:
    reader = csv.DictReader(stream)
    assert len(reader.fieldnames) == 140, "Expected 140 CSV columns"
    rows = list(reader)
assert sorted(row["finding_hash"] for row in rows) == findings, "CSV findings differ from JSON"
assert all(row["target_port"] == "" for row in rows), "Expected empty CSV target ports"
events = [json.loads(line) for line in (root / "report.nuclei").read_bytes().splitlines()]
assert sorted(e["meta"]["qureddy:finding_hash"] for e in events) == findings, "Nuclei findings differ from JSON"
components = json.loads((root / "report.cbom").read_bytes())["components"]
assert len(components) == 6, f"Expected six CBOM components, got {len(components)}"
lines = [json.loads(line) for line in (root / "report.jsonl").read_bytes().splitlines()]
assert lines[-1]["type"] == "scan_summary", "Missing JSONL scan summary"
assert sorted(row["finding_hash"] for row in lines[:-1]) == findings, "JSONL findings differ from JSON"
bundle = root / "bundle"
manifest = json.loads((bundle / "manifest.json").read_bytes())
assert manifest["status"] == "complete" and len(manifest["artifacts"]) == 7, "Expected a complete seven-file bundle"
for row in manifest["artifacts"]:
    content = (bundle / row["name"]).read_bytes()
    assert hashlib.sha256(content).hexdigest() == row["sha256"], f"Checksum mismatch for {row['name']}"
print(f"PASS  {len(reader.fieldnames)} CSV columns. {len(findings)} findings match JSON, JSONL, CSV and Nuclei.")
print("PASS  Bundle checksums verified for", ", ".join(row["name"] for row in manifest["artifacts"]))
print(f"\nCBOM inventory ({len(components)} components)")
for component in components:
    print(f"  {component['name']}")
print("\nCoverage")
for item in scan["coverage"]:
    print(f"  {item['collector']:<15} {item['scope']:<17} {item['state']:<10} {item['reason']}")
print("QuScore  ", scan["summary"]["quscore_reason"])
if (root / "report.html").exists():
    html = (root / "report.html").read_text(encoding="utf-8")
    assert "<html" in html.lower() and "qureddy.test" in html, "Missing HTML markup or domain"
if (root / "report.pdf").exists():
    pdf = (root / "report.pdf").read_bytes()
    assert pdf.startswith(b"%PDF-") and pdf.rstrip().endswith(b"%%EOF"), "Invalid PDF header or trailer"
PY
if command -v pdftotext >/dev/null 2>&1 && [ -s "$out/report.pdf" ]; then
  pdftotext "$out/report.pdf" "$out/pdf.txt"
  grep -qi 'qureddy.test' "$out/pdf.txt" || {
    printf 'FAIL  Extracted PDF text is missing the fixture domain.\n' >&2
    exit 1
  }
  printf 'Verified the domain in extracted PDF text.\n'
fi
for report in report.html pdf.txt; do
  if [ -s "$out/$report" ] && grep -qi 'PQC Ready' "$out/$report"; then
    printf 'WARN  %s shows "PQC Ready" for an ungraded receipt. Domain readiness is unknown.\n' "$report" >&2
    warnings=$((warnings + 1))
  fi
done
exit "$failed"
