# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Compare one live MailHog result across JSON, SARIF and OCSF for #1921 to #1923."""

from __future__ import annotations

import io
import json
from collections import Counter
from typing import TYPE_CHECKING, Any

from qureddy.core.errors import QureddyError
from qureddy.output.json import render_json
from qureddy.output.ocsf import render_ocsf
from qureddy.output.sarif import render_sarif
from qureddy.scanners.common.dns_resolver import lab_resolver
from qureddy.scanners.email.report import check_inbox

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult

type Row = dict[str, Any]
_ZONE = "qureddy.test"
_DETECTION, _VULNERABILITY = 2004, 2002
_FIELDS = (
    "confidence",
    "protocol",
    "algorithm",
    "primitive",
    "key_size",
    "protocol_version",
    "negotiated_group",
    "oid",
    "bom_ref",
    "classification_status",
    "runtime",
    "nist_quantum_security_level",
    "classical_security_level",
    "cvss_score",
    "cvss_metrics",
)


def _capture() -> ScanResult:
    """Read one original in memory and require an exact loopback zone before collection."""
    local = lab_resolver(_ZONE)
    if not local or local.zone != _ZONE:
        raise SystemExit("Configure the qureddy.test loopback DNS service.")
    return check_inbox(_ZONE, "http://127.0.0.1:8025", user="", password=str)


def _render(result: ScanResult) -> tuple[Row, list[Row], list[Row]]:
    """Render all projections from the same observation, including the same scan ID."""
    native, sarif, ocsf = io.StringIO(), io.StringIO(), io.StringIO()
    render_json(result, native)
    render_sarif(result, sarif)
    render_ocsf(result, ocsf)
    (run,) = json.loads(sarif.getvalue())["runs"]
    events = [json.loads(line) for line in ocsf.getvalue().splitlines()]
    return json.loads(native.getvalue()), run["results"], events


def _diff(expected: Row, actual: Row) -> list[str]:
    """Require the original JSON types, including numeric zero, without printing values."""
    return [k for k, v in expected.items() if type(actual.get(k)) is not type(v) or actual[k] != v]


def _ocsf(event: Row, finding: Row, links: Row, fields: Row) -> list[str]:
    entries = event["enrichments"]
    linked = [item for item in entries if item["name"] == "finding_info.uid"]
    if len(linked) != 1 or linked[0]["value"] != finding["id"]:
        return ["UID enrichment"]
    cwes = finding.get("cwe_ids", [])
    expected = links | ({"cwe_ids": cwes} if cwes else {})
    errors = _diff(expected, linked[0]["data"])
    data = {k: v for item in entries for k, v in item["data"].items()}
    errors.extend(_diff(fields, data))
    if event["class_uid"] != (_VULNERABILITY if cwes else _DETECTION):
        errors.append("class_uid")
    vulnerabilities = event.get("vulnerabilities", [])
    ids = [v["cwe"]["uid"] for v in vulnerabilities]
    if ids != cwes or (not cwes and "vulnerabilities" in event):
        errors.append("vulnerabilities")
    if (remedy := finding.get("remediation")) and any(
        r.get("remediation", {}).get("desc") != remedy for r in vulnerabilities or [event]
    ):
        errors.append("remediation")
    return errors


def check_exports(result: ScanResult) -> None:
    """Count actual coverage separately from missing exports. Never log messages or IDs."""
    scan, results, events = _render(result)
    findings = scan["findings"]
    ids = {f["id"] for f in findings}
    sarif = {r["properties"]["finding_id"]: r for r in results}
    ocsf = {e["finding_info"]["uid"]: e for e in events}
    if not ids or ids != sarif.keys() or ids != ocsf.keys():
        raise SystemExit("Empty scan or mismatched finding IDs.")
    if not len(ids) == len(findings) == len(results) == len(events):
        raise SystemExit("Duplicate findings or events.")
    losses: Counter[str] = Counter()
    for f in findings:
        fields = {k: f[k] for k in _FIELDS if f.get(k) is not None}
        links = {k: f[k] for k in ("finding_hash", "asset_id", "evidence_ids")}
        links["scan_id"] = scan["scan"]["scan_id"]
        row = sarif[f["id"]]
        if row["fingerprints"]["finding_hash"] != links["finding_hash"]:
            losses["SARIF fingerprint"] += 1
        if [taxon["id"] for taxon in row.get("taxa", [])] != f.get("cwe_ids", []):
            losses["SARIF CWE IDs"] += 1
        if row["properties"].get("remediation") != f.get("remediation"):
            losses["SARIF remediation"] += 1
        losses.update(f"SARIF {k}" for k in _diff(links | fields, row["properties"]))
        losses.update(f"OCSF {k}" for k in _ocsf(ocsf[f["id"]], f, links, fields))
    print(f"{len(ids)} JSON findings, {len(results)} SARIF results, {len(events)} OCSF events")
    for key in ("algorithm", "key_size", "cvss_score", "cvss_metrics", "cwe_ids"):
        print(f"{key} populated: {sum(f.get(key) is not None for f in findings)}")
    if losses:
        raise SystemExit(f"Export mismatches by field: {dict(losses)}")
    print("PASS · all populated fields and ordered evidence links matched")


if __name__ == "__main__":
    try:
        check_exports(_capture())
    except QureddyError, ValueError, KeyError, OSError, TypeError, AttributeError:
        raise SystemExit("Malformed local configuration or unexpected report structure.") from None
