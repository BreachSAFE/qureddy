# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Check #1911 with two different deliveries from the live loopback MailHog inbox."""

from __future__ import annotations

import csv
import io
import json
from contextlib import closing
from datetime import UTC, datetime
from typing import Any

from pydantic import ValidationError

from qureddy.core.email import DNS_DKIM_SOURCE, EmailReceipt, MailDelivery
from qureddy.core.email_policy import DeliveryContext
from qureddy.core.email_score import EmailScore
from qureddy.core.models import ScanResult
from qureddy.output.cbom import build_cbom_payload
from qureddy.output.csv_prisma import render_prisma_csv
from qureddy.output.jsonl import render_jsonl
from qureddy.output.nuclei_jsonl import render_nuclei_jsonl
from qureddy.output.ocsf import render_ocsf
from qureddy.output.sarif import render_sarif
from qureddy.scanners.common.dns_resolver import mail_resolver
from qureddy.scanners.email.eml import parse_message
from qureddy.scanners.email.mailhog import _candidate, _connection, _search
from qureddy.scanners.email.publisher import policy_records, policy_target
from qureddy.scanners.email.report import _build_report
from qureddy.scanners.email.signing_dns import SigningDNS

_PAIR = 2
_ZONE = "qureddy.test"
_INBOX = "http://127.0.0.1:8025"


def _require(ok: bool, message: str) -> None:
    if not ok:
        raise SystemExit(message)


def _batch() -> EmailReceipt:
    """Use MailHog's original bytes and the configured DNS zone. No messages leave the lab."""
    resolver = mail_resolver(_ZONE)
    if resolver is None or resolver.zone != _ZONE:
        raise SystemExit("The loopback qureddy.test resolver is required.")
    with closing(_connection(_INBOX)) as client:
        page = _search(client, _ZONE)
    keys = SigningDNS(resolver)
    selected: dict[str, MailDelivery] = {}
    for item in page:
        if not (candidate := _candidate(item, _ZONE)):
            continue
        message = parse_message(candidate[1], profile=keys, recovery="report").local
        if message is None or message.author_domain != _ZONE:
            continue
        if message.dkim_examination == "unsigned":
            selected["unsigned"] = message
        elif any(sig.verdict == "pass" for sig in message.signatures):
            selected["verified"] = message
        if len(selected) == _PAIR:
            break
    _require(len(selected) == _PAIR, "Need both an unsigned and a verified original in MailHog.")
    return EmailReceipt(
        domain=_ZONE,
        deliveries=tuple(selected.values()),
        dns=policy_records(_ZONE, resolver) + keys.records,
    )


def _scan(receipt: EmailReceipt) -> ScanResult:
    return _build_report(
        policy_target(_ZONE), receipt, datetime.now(UTC), source=DNS_DKIM_SOURCE, resolved=True
    )


def _check_damaged(raw: dict[str, Any]) -> bool:
    """Alter only the index of the real report. No synthesized deliveries or DNS data."""
    summary = raw["summary"]
    a, b = summary.pop("delivery_scores").items()
    variants = {
        "absent": None,
        "empty": {},
        "partial": dict([a]),
        "swapped": {a[0]: b[1], b[0]: a[1]},
    }
    accepted = []
    for kind, index in variants.items():
        if index is not None:
            summary["delivery_scores"] = index
        try:
            replay = ScanResult.model_validate_json(json.dumps(raw))
        except ValidationError as exc:
            if not any("delivery" in e["msg"].lower() for e in exc.errors(include_input=False)):
                raise
            print(f"Rejected {kind} delivery index")
        else:
            scores = [
                replay.quscore_metadata_for(f).get("quscore")
                for f in replay.findings
                if f.rule_id == "email.delivery"
            ]
            accepted.append(kind)
            print(f"Accepted {kind} index, delivery grades {scores}")
    return not accepted


def _expected(receipt: EmailReceipt, report: ScanResult) -> dict[str, int]:
    """Compare batch rows against independently scored originals, never the aggregate."""
    grades: dict[str, int] = {}
    for message in receipt.deliveries:
        single = _scan(EmailReceipt(domain=_ZONE, local=message, dns=receipt.dns))
        restored = ScanResult.model_validate_json(single.model_dump_json())
        score = restored.summary.quscore
        if not isinstance(score, EmailScore) or score.score is None or score.scope != "message":
            raise SystemExit("Expected a single message assessment.")
        grades[message.run_id] = score.score
    _require(len(set(grades.values())) == _PAIR, "Expected distinct numeric grades.")
    by_asset: dict[str, int] = {}
    scores = report.summary.delivery_scores
    for row in report.evidence:
        if isinstance(row.email, DeliveryContext):
            value = grades[row.email.run_id]
            _require(scores[row.id].score == value, "Delivery changed when batched.")
            by_asset[row.asset_id] = value
    _require(len(scores) == len(by_asset) == _PAIR, "Expected two delivery IDs.")
    policy = report.summary.policy_score
    if not policy or policy.score is None:
        raise SystemExit("Need a separate numeric policy grade.")
    by_asset[report.assets[0].id] = policy.score
    print(f"MailHog grades {sorted(grades.values())}, policy {policy.score}")
    return by_asset


def _cbom(report: ScanResult, expected: dict[str, int]) -> None:
    """Bind each CBOM finding's number to its exported asset ID."""
    payload = build_cbom_payload(report)
    rows: dict[str, dict[str, str]] = {}
    for component in [payload["metadata"]["component"], *payload.get("components", [])]:
        for prop in component.get("properties", []):
            key, _, field = prop["name"].rpartition(".")
            if key.startswith("qureddy:finding.") and field in {"asset_id", "quscore"}:
                rows.setdefault(key, {})[field] = prop["value"]
    _require(len(rows) == len(report.findings), "CBOM finding count changed.")
    for row in rows.values():
        _require(
            row.get("quscore") == str(expected[row["asset_id"]]), "CBOM grade absent or changed."
        )


def _ocsf_row(event: dict[str, Any]) -> tuple[str, int]:
    (score,) = [e["data"] for e in event["enrichments"] if e["type"] == "qureddy_assessment"]
    return event["finding_info"]["uid"], score["quscore"]


def _exports(report: ScanResult, by_asset: dict[str, int]) -> None:
    """Compare the six affected projections using finding IDs or CBOM asset references."""
    expected = {f.id: by_asset[f.asset_id] for f in report.findings}
    _cbom(report, by_asset)
    stream = io.StringIO()
    render_prisma_csv(report, stream)
    rows = csv.DictReader(io.StringIO(stream.getvalue()))
    _require({r["finding_id"]: int(r["quscore_score"]) for r in rows} == expected, "CSV drift.")
    stream = io.StringIO()
    render_jsonl(report, stream)
    *entries, summary = [json.loads(line) for line in stream.getvalue().splitlines()]
    _require(len(summary["delivery_scores"]) == _PAIR, "Lost JSONL delivery index.")
    data = [item["info"]["metadata"] for item in entries]
    _require({r["finding_id"]: r["quscore"] for r in data} == expected, "JSONL drift.")
    stream = io.StringIO()
    render_nuclei_jsonl(report, stream)
    data = [json.loads(line)["meta"] for line in stream.getvalue().splitlines()]
    actual = {row["qureddy:finding_id"]: row["qureddy:quscore"] for row in data}
    _require(actual == expected, "Nuclei drift.")
    stream = io.StringIO()
    render_ocsf(report, stream)
    events = map(json.loads, stream.getvalue().splitlines())
    _require(dict(map(_ocsf_row, events)) == expected, "OCSF drift.")
    stream = io.StringIO()
    render_sarif(report, stream)
    data = [row["properties"] for row in json.loads(stream.getvalue())["runs"][0]["results"]]
    _require({r["finding_id"]: r["quscore"] for r in data} == expected, "SARIF drift.")
    print(f"PASS · {len(expected)} findings · CSV, JSONL, Nuclei, OCSF, SARIF and CBOM")


def _check_distinct_assets(report: ScanResult) -> None:
    """An intact index cannot make two different deliveries on one asset unambiguous."""
    raw = report.model_dump(mode="json")
    rows = [row for row in raw["evidence"] if row["id"] in report.summary.delivery_scores]
    signed = next(row for row in rows if row["email"]["dkim_examination"] == "signed")
    unsigned = next(row for row in rows if row["email"]["dkim_examination"] == "unsigned")
    unsigned["asset_id"] = signed["asset_id"]
    try:
        ScanResult.model_validate_json(json.dumps(raw))
    except ValidationError as exc:
        if not any("delivery" in e["msg"].lower() for e in exc.errors(include_input=False)):
            raise
        print("PASS · duplicate delivery asset rejected")
        return
    raise SystemExit("Two different deliveries were accepted on the same asset.")


def _check_key_scope(report: ScanResult) -> None:
    """A sibling TXT lookup in this very report cannot replace the signing selector."""
    signature = next(f for f in report.findings if f.rule_id == "email.dkim.signature")
    key = next(e for e in report.evidence if e.dns and e.dns.name == f"_dmarc.{_ZONE}")
    refs = (signature.evidence_ids[0], key.id)
    unrelated = signature.model_copy(update={"evidence_ids": refs})
    metadata = report.quscore_metadata_for(unrelated)
    _require("quscore" not in metadata, "Unrelated publisher TXT row authorized a message grade.")
    print("PASS · unrelated domain TXT excluded from signature attribution")


def main() -> None:
    """Replay the live report with an intact index, then test only index integrity."""
    receipt = _batch()
    report = _scan(receipt)
    by_asset = _expected(receipt, report)
    raw = report.model_dump(mode="json")
    valid = _check_damaged(report.model_dump(mode="json"))
    _check_key_scope(report)
    _check_distinct_assets(report)
    for order in ("original", "reversed"):
        replay = ScanResult.model_validate_json(json.dumps(raw))
        print(f"Replaying {order} evidence and findings")
        _require(replay.summary == report.summary, "Reordering changed the assessment.")
        _exports(replay, by_asset)
        raw["findings"].reverse()
        raw["evidence"].reverse()
    _require(valid, "A damaged delivery index was accepted.")


if __name__ == "__main__":
    main()
