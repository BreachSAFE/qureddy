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
printf 'Reports retained in %s\n' "$out"
receipt=$PWD/tests/fixtures/email/delivery.json
export PYTHONDONTWRITEBYTECODE=1
failed=0
.venv/bin/python -m pytest -q -o addopts='' tests/test_email*.py tests/test_csv_prisma.py \
  tests/test_cli/test_render.py tests/test_cli/test_output_ergonomics.py \
  tests/test_nuclei_jsonl.py tests/test_jsonl.py tests/test_cli_package_imports.py || failed=1

qureddy scan email --help > "$out/help.txt"
grep -q -- '--output-dir' "$out/help.txt"
render_email() {
  qureddy scan email qureddy.test --evidence "$receipt" "$@"
}
for fmt in rich4 rich json jsonl cbom markdown csv nuclei html pdf; do
  case "$fmt" in
    html|pdf)
      if ! command -v breachsafe-pdf >/dev/null 2>&1; then
        printf 'NOT RUN %s requires breachsafe-pdf on PATH\n' "$fmt" >&2
        failed=1
        continue
      fi ;;
  esac
  if render_email --format "$fmt" -o "$out/report.$fmt" >"$out/$fmt.stdout" 2>"$out/$fmt.stderr" \
    && [ -s "$out/report.$fmt" ] && [ ! -s "$out/$fmt.stdout" ]; then
    printf 'Wrote %s\n' "$fmt"
  else
    printf 'FAIL %s. See %s/%s.stderr\n' "$fmt" "$out" "$fmt" >&2
    failed=1
  fi
done
render_email --format rich4 -vvv > "$out/detail.rich4"
grep -q 'qureddy.test' "$out/detail.rich4"
render_email --output-dir "$out/bundle"
printf 'previous report' > "$out/existing"
printf '{"private-marker":' > "$out/invalid.json"
rc=0
qureddy scan email qureddy.test --evidence "$out/invalid.json" -o "$out/existing" \
  >"$out/invalid.stdout" 2>"$out/invalid.stderr" || rc=$?
[ "$rc" = 4 ] && [ ! -s "$out/invalid.stdout" ] && [ "$(cat "$out/existing")" = 'previous report' ] || exit 1
if grep -q 'private-marker' "$out/invalid.stderr"; then exit 1; fi

.venv/bin/python - "$out" <<'PY'
import csv
import hashlib
import json
import sys
from pathlib import Path

root = Path(sys.argv[1])
scan = json.loads((root / "report.json").read_bytes())
assert scan["target"]["locator"] == "email://qureddy.test"
assert scan["target"]["port"] is None
findings = {item["finding_hash"] for item in scan["findings"]}
assert len(findings) == 2
with (root / "report.csv").open(encoding="utf-8", newline="") as stream:
    reader = csv.DictReader(stream)
    assert len(reader.fieldnames) == 140
    rows = list(reader)
assert {row["finding_hash"] for row in rows} == findings
assert all(row["target_port"] == "" for row in rows)
events = [json.loads(line) for line in (root / "report.nuclei").read_bytes().splitlines()]
assert {e["meta"]["qureddy:finding_hash"] for e in events} == findings
assert len(json.loads((root / "report.cbom").read_bytes())["components"]) == 6
lines = [json.loads(line) for line in (root / "report.jsonl").read_bytes().splitlines()]
assert lines[-1]["type"] == "scan_summary"
bundle = root / "bundle"
manifest = json.loads((bundle / "manifest.json").read_bytes())
assert manifest["status"] == "complete" and len(manifest["artifacts"]) == 7
for row in manifest["artifacts"]:
    content = (bundle / row["name"]).read_bytes()
    assert hashlib.sha256(content).hexdigest() == row["sha256"]
print("Verified 140 columns, two finding hashes, six assets and seven bundle artifacts.")
if (root / "report.html").exists():
    html = (root / "report.html").read_text(encoding="utf-8")
    assert "<html" in html.lower() and "qureddy.test" in html
if (root / "report.pdf").exists():
    pdf = (root / "report.pdf").read_bytes()
    assert pdf.startswith(b"%PDF-") and pdf.rstrip().endswith(b"%%EOF")
PY
if command -v pdftotext >/dev/null 2>&1 && [ -s "$out/report.pdf" ]; then
  pdftotext "$out/report.pdf" "$out/pdf.txt"
  grep -qi 'qureddy.test' "$out/pdf.txt"
  printf 'Verified the domain in extracted PDF text.\n'
fi
exit "$failed"
