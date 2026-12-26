# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""An attempted MTA-STS fetch must leave evidence on the right policy receipt (#1670).

Use the running qureddy.test CoreDNS service. Obtain the route and indicator from
live DNS. Compare the recorded state before and after a failed loopback request.
Export both observations together and check each delivery's own subject and score.
"""

from __future__ import annotations

import csv
import io
import json
import socket
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any
from uuid import uuid4

from qureddy.core.dns import response_for
from qureddy.core.email import EmailReceipt, MailDelivery
from qureddy.core.email_policy import MailRoute
from qureddy.core.email_routes import mx_routes
from qureddy.core.email_score import EmailScore
from qureddy.core.models import ScanResult
from qureddy.output.csv_prisma import render_prisma_csv
from qureddy.output.ocsf import render_ocsf
from qureddy.output.sarif import render_sarif
from qureddy.scanners.common.dns_resolver import mail_resolver
from qureddy.scanners.email.publisher import policy_records
from qureddy.scanners.email.report import import_email
from qureddy.scanners.email.sts_https import _fetch, _indicator

_DOMAIN = "qureddy.test"
_GAP = "email.mta_sts.fetch_failed"


def _observe() -> tuple[MailRoute, MailRoute]:
    """Keep a local port reserved without listening so the HTTPS request fails."""
    resolver = mail_resolver(_DOMAIN)
    if not resolver or resolver.zone != _DOMAIN:
        raise SystemExit("Configure the qureddy.test DNS lab first.")
    records = policy_records(_DOMAIN, resolver)
    indicator = _indicator(_DOMAIN, records)
    mx = response_for(records, _DOMAIN, "MX")
    hosts = mx_routes(mx)
    if not indicator or not mx or not hosts or len(hosts) != 1:
        raise SystemExit("Expected an MTA-STS indicator and exactly one local route.")
    before = MailRoute(
        recipient_domain=_DOMAIN, mx=next(iter(hosts)), observed_at=mx.observed_at, sts_id=indicator
    )
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        fetch = _fetch(_DOMAIN, reserve.getsockname()[1], indicator, hosts)
    if fetch.result != "unavailable":
        raise SystemExit("Expected a connection failure.")
    after = before.model_copy(update={"sts_fetch": fetch.result, "observed_at": fetch.observed_at})
    return before, after


def _delivery(route: MailRoute) -> MailDelivery:
    """Assign each actual observation its own delivery identity."""
    return MailDelivery.model_validate(
        {"author_domain": _DOMAIN, "run_id": uuid4().hex, "route": route}
    )


def _scan(capture: EmailReceipt) -> ScanResult:
    """Round-trip the live receipt and the canonical result before comparing exports."""
    with TemporaryDirectory() as directory:
        receipt = Path(directory) / "capture.json"
        receipt.write_text(capture.model_dump_json(exclude_unset=True))
        report = import_email(None, receipt)
    return ScanResult.model_validate_json(report.model_dump_json())


def _check(route: MailRoute) -> int:
    """Only the attempted route may carry uncertainty across JSON and CSV."""
    result = _scan(EmailReceipt(local=_delivery(route)))
    score = result.summary.quscore
    expected = (_GAP,) if route.sts_fetch else ()
    if not isinstance(score, EmailScore) or score.scope != "policy" or score.score is None:
        raise SystemExit("Missing route policy score.")
    if score.policy_gaps != expected:
        raise SystemExit("Missing or unexpected MTA-STS gap.")
    stream = io.StringIO()
    render_prisma_csv(result, stream)
    (row,) = csv.DictReader(io.StringIO(stream.getvalue()))
    if (_GAP in row["Description"]) != bool(expected):
        raise SystemExit("Exported MTA-STS status differs from JSON.")
    print(route.sts_fetch or "unattempted", score.score, score.policy_gaps)
    return score.score


def _no_risk_fields(record: dict[str, Any]) -> dict[str, Any]:
    """Reject risk fields and risk enrichment labels anywhere in either event format."""
    labels = (*record, record.get("name"), record.get("type"))
    if any(isinstance(key, str) and key.startswith("risk") for key in labels):
        raise SystemExit("QuScore exported as risk.")
    return record


def _check_run(scan: ScanResult, fields: dict[str, Any], locators: dict[str, str]) -> None:
    """The MTA-STS gap distinguishes the chosen delivery even with equal numeric scores."""
    scores = scan.summary.delivery_scores
    selected = [ref for ref, score in scores.items() if score == scan.summary.quscore]
    if len(selected) != 1:
        raise SystemExit("Expected one independently identifiable primary delivery.")
    (source,) = [item for item in scan.evidence if item.id == selected[0]]
    if fields["qureddy:target.locator"] != scan.target.locator:
        raise SystemExit("SARIF run lost its domain target.")
    if fields["qureddy:assessment.locator"] != locators[source.asset_id]:
        raise SystemExit("SARIF run points to the wrong primary delivery.")
    if fields["qureddy:assessment"] != scan.summary.quscore_metadata():
        raise SystemExit("SARIF run changed its primary assessment.")


def _exports(scan: ScanResult, locators: dict[str, str]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Match by finding ID because renderers can sort observations differently."""
    sarif, ocsf = io.StringIO(), io.StringIO()
    render_sarif(scan, sarif)
    render_ocsf(scan, ocsf)
    (run,) = json.loads(sarif.getvalue(), object_hook=_no_risk_fields)["runs"]
    _check_run(scan, run["properties"], locators)
    events = [
        json.loads(line, object_hook=_no_risk_fields) for line in ocsf.getvalue().splitlines()
    ]
    results = {row["properties"]["finding_id"]: row for row in run["results"]}
    records = {event["finding_info"]["uid"]: event for event in events}
    expected = {finding.id for finding in scan.findings}
    if len(run["results"]) != len(events) or len(events) != len(expected):
        raise SystemExit("SARIF or OCSF dropped or duplicated a delivery.")
    if results.keys() != expected or records.keys() != expected:
        raise SystemExit("SARIF or OCSF changed a finding ID.")
    return results, records


def _check_subject(
    locator: str, parent: str, row: dict[str, Any], event: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Check both visible subjects before comparing the linked OCSF data."""
    (location,) = row["locations"]
    items = event["enrichments"]
    (assessment,) = [item for item in items if item["type"] == "qureddy_assessment"]
    (links,) = [item["data"] for item in items if item["name"] == "finding_info.uid"]
    if location["physicalLocation"]["artifactLocation"]["uri"] != locator:
        raise SystemExit("SARIF artifact URI differs from the finding's asset locator.")
    if location["logicalLocations"][0]["fullyQualifiedName"] != locator:
        raise SystemExit("SARIF logical location refers to the wrong delivery.")
    if [r["uid"] for r in event["resources"]] != [locator, parent]:
        raise SystemExit("OCSF lost the delivery or parent domain.")
    if assessment["value"] != locator:
        raise SystemExit("OCSF resource or assessment refers to the wrong delivery.")
    if assessment["name"] != "resources[0].uid":
        raise SystemExit("OCSF assessment is detached from the resource.")
    return links, assessment["data"]


def _check_batch(original: MailRoute, unavailable: MailRoute) -> None:
    """Each assessment must refer to its own delivery even when the numbers coincide."""
    deliveries = (_delivery(original), _delivery(unavailable))
    scan = _scan(EmailReceipt(deliveries=deliveries))
    locators = {a.id: a.locator for a in scan.assets}
    subjects = {locators[f.asset_id] for f in scan.findings}
    refs = {ref for f in scan.findings for ref in f.evidence_ids}
    if subjects != {f"{scan.target.locator}/deliveries/{item.run_id}" for item in deliveries}:
        raise SystemExit("Missing distinct delivery subjects.")
    if len(refs) != len(deliveries) or refs != scan.summary.delivery_scores.keys():
        raise SystemExit("Missing distinct delivery assessments.")
    results, records = _exports(scan, locators)
    for finding in scan.findings:
        row, event = results[finding.id], records[finding.id]
        links, assessment = _check_subject(
            locators[finding.asset_id], scan.target.locator, row, event
        )
        fields = row["properties"]
        evidence_ids = list(finding.evidence_ids)
        for data in (fields, links):
            if data["asset_id"] != finding.asset_id or data["evidence_ids"] != evidence_ids:
                raise SystemExit("Delivery asset or evidence IDs changed.")
        grade = {k: v for k, v in fields.items() if k.startswith("quscore")}
        if not grade or grade != assessment or grade != scan.quscore_metadata_for(finding):
            raise SystemExit("Delivery assessment differs from the scoped QuScore.")
    print("PASS · both SARIF and OCSF deliveries retained their asset, evidence and QuScore")


if __name__ == "__main__":
    original, unavailable = _observe()
    if _check(original) != _check(unavailable):
        raise SystemExit("Failed retrieval changed indicator credit.")
    print("PASS · attempted fetch preserved separately from recorded indicator")
    _check_batch(original, unavailable)
