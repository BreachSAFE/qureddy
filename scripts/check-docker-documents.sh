#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Two live CLI scans -> one Docker volume -> offline cross-format validation.
set -euo pipefail
domain=${1:-qureddy.test}
image=${QUREDDY_DOCKER_IMAGE:-docker.io/breachsafe/qureddy:latest}
pull=${QUREDDY_DOCKER_PULL:-always}
network=(--network bridge)
if [[ "$domain" == *.test ]]; then
    config=${XDG_CONFIG_HOME:-$HOME/.config}/qureddy/test-dns.json
    [[ -f "$config" ]] || { echo "Missing lab resolver config: $config" >&2; exit 4; }
    network=(--network host -e XDG_CONFIG_HOME=/config -v "$config:/config/qureddy/test-dns.json:ro")
fi

# The image owns its working directory, including on hosts with a different UID.
volume=$(docker volume create)
cleanup() {
    if [[ -n ${stdout:-} ]]; then rm -f "$stdout"; fi
    docker volume rm "$volume" >/dev/null
}
trap cleanup EXIT
stdout=$(mktemp)
run=(docker run --rm --pull="$pull" -v "$volume:/var/lib/qureddy")
scan_email() {
    "${run[@]}" "${network[@]}" "$image" scan email "$domain" "$@" </dev/null >"$stdout"
    [[ ! -s "$stdout" ]] || { echo 'Unexpected stdout during file export' >&2; exit 1; }
}

scan_email --format html --format pdf --format json --format cbom -o selected
scan_email --format pdf --format html --format sarif --output-dir bundle
"${run[@]}" --network none --entrypoint python -i "$image" - "$domain" <<'PY'
import hashlib
import json
from pathlib import Path
import subprocess
import sys

from qureddy.output.email_document import visible_html_text


def check_grade(text, scan, artifact):
    """Compare the visible card to JSON. The same subtotal in prose is insufficient."""
    score = scan["summary"]["quscore"]
    number = score["score"]
    label = "Ungraded" if number is None else str(number)
    if score["rating"]:
        label += f" {score['rating']}"
    expected = f"QUSCORE™ {label} {score['scope'].title()} · {score['status'].title()}"
    compact = "".join(text.split())
    assert compact.count("QUSCORE™") == 1, f"{artifact}: expected one grade"
    assert expected.replace(" ", "") in compact, f"{artifact}: wrong headline"
    if score["rating"] is None:
        reason = "".join(scan["summary"]["quscore_reason"].split())
        assert reason and reason in compact, f"{artifact}: missing reason"
    return expected


if not __debug__:
    sys.exit("Enable Python assertions to validate the reports")
documents = {"scan.json", "scan.cdx.json", "report.pdf", "report.html"}
extras = {"scan.jsonl", "findings.csv", "scan.rich.txt", "scan.md", "cbom.md", "scan.sarif"}
for folder in (Path("selected"), Path("bundle")):
    files = {p.name for p in folder.iterdir()}
    scan = json.loads((folder / "scan.json").read_bytes())
    scan_id = scan["scan"]["scan_id"]
    assert scan["target"]["host"] == sys.argv[1] and scan_id, f"{folder}: wrong target"
    cbom = json.loads((folder / "scan.cdx.json").read_bytes())
    ids = [p["value"] for p in cbom["metadata"]["properties"] if p["name"] == "qureddy:scan.id"]
    assert ids == [scan_id], f"{folder}: CBOM ID mismatch"
    html = visible_html_text((folder / "report.html").read_text("utf-8"))
    assert scan_id in html, f"{folder}: HTML ID mismatch"
    label = check_grade(html, scan, folder / "report.html")
    pdf = subprocess.check_output(["pdftotext", "-raw", folder / "report.pdf", "-"], timeout=10)
    assert scan_id.encode() in pdf, f"{folder}: PDF ID mismatch"
    check_grade(pdf.decode("utf-8"), scan, folder / "report.pdf")
    if folder.name == "selected":
        assert files == documents, f"Unexpected selection: {files}"
    else:
        files.remove("manifest.json")
        assert documents | extras <= files, f"Missing artifacts: {(documents | extras) - files}"
        assert json.loads((folder / "scan.sarif").read_bytes())["version"] == "2.1.0"
        manifest = json.loads((folder / "manifest.json").read_bytes())
        assert manifest["status"] == "complete", "Incomplete bundle"
        entries = manifest["artifacts"]
        assert sorted(row["name"] for row in entries) == sorted(files), "Manifest names mismatch"
        for row in entries:
            data = (folder / row["name"]).read_bytes()
            assert len(data) == row["size"], row["name"]
            assert hashlib.sha256(data).hexdigest() == row["sha256"], row["name"]
    print(f"PASS {folder}  {scan_id}  {len(files)} artifacts  {label}  clean stdout")
PY
