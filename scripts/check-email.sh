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
export PYTHONDONTWRITEBYTECODE=1
if [ "$#" -eq 1 ] && [ "$1" = "--message" ]; then
  .venv/bin/python -m pytest -q -o addopts='' tests/test_email*.py
  printf '\nSigned lab message checked against the saved RSA key (Rich4 -vvv)\n'
  exec qureddy --email tests/fixtures/email/delivery.eml \
    --dkim-key tests/fixtures/email/delivery-key.txt --format rich4 -vvv
fi
if [ "$#" -ne 0 ]; then
  echo 'Usage: sh scripts/check-email.sh [--message]' >&2
  exit 4
fi

out=$(mktemp -d "${TMPDIR:-/tmp}/qureddy-email.XXXXXXXX")
finish_email_check() {
  status=$?
  if [ "$status" -ne 0 ]; then
    printf '\nFAIL  Email checks exited with status %s.\n' "$status" >&2
  else
    printf '\nPASS  Offline email checks completed.\n'
  fi
  printf 'Report copies retained in %s\n' "$out"
}
trap finish_email_check EXIT
receipt=$PWD/tests/fixtures/email/delivery.json
failed=0
printf '\nFocused tests for email and shared outputs\n'
.venv/bin/python -m pytest -q -o addopts='' tests/test_email*.py tests/test_csv_prisma.py \
  tests/test_cli/test_main.py tests/test_cli/test_render.py tests/test_cli/test_output_ergonomics.py \
  tests/test_nuclei_jsonl.py tests/test_jsonl.py tests/test_cli_package_imports.py || failed=1

qureddy scan email --help > "$out/help.txt"
grep -q -- '--output-dir' "$out/help.txt" || {
  printf 'FAIL  Email help is missing --output-dir.\n' >&2
  exit 1
}
render_email() {
  qureddy scan email "$receipt" "$@"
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

if [ -s "$out/report.pdf" ]; then
  if command -v pdftotext >/dev/null 2>&1; then
    pdftotext -raw "$out/report.pdf" "$out/pdf.txt"
  else
    printf 'NOT RUN PDF assessment requires pdftotext on PATH.\n' >&2
    failed=1
  fi
fi
.venv/bin/python -m scripts.validate_email_reports "$out"
if [ "$failed" -eq 0 ]; then
  .venv/bin/python -m scripts.check_email_order "$out"
fi
exit "$failed"
