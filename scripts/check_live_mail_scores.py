# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Read live projections from check-live-mail-scores.sh without logging mail or raw output."""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path
from typing import Any

_MAX_PORT = 65535
_COLUMNS = 140
_MIN, _MAX = 300, 850
_DANE = "email.dane.unassessed"


def _require(ok: bool, message: str) -> None:
    if not ok:
        raise SystemExit(message)


def _check_zone(zone: str, settings: str) -> None:
    config = json.loads(Path(settings).read_bytes())
    port = config.get(zone)
    _require(type(port) is int and 1 <= port <= _MAX_PORT, "Missing numeric DNS port.")


def _reference(summary: dict[str, Any], zone: str) -> dict[str, dict[str, str]]:
    """Use real subtotals, requiring this lab to exercise the ungraded DANE case."""
    _require(summary["target"] == f"email://{zone}", "Unexpected email subject.")
    sources = [e["dns"]["source"] for e in summary["email_evidence"] if e.get("dns")]
    _require(
        bool(sources) and all(s.startswith("loopback-") for s in sources), "Expected local DNS."
    )
    policy, message = summary["policy_score"], summary["quscore"]
    _require(
        policy["scope"] == "policy"
        and policy["status"] == "provisional"
        and policy["rating"] is None
        and policy["policy_gaps"] == [_DANE],
        "This check requires an unresolved DANE policy with a withheld letter.",
    )
    _require(
        message["scope"] == "message"
        and message["status"] in {"limited", "adverse"}
        and message["rating"] in {"A+", "A", "B", "C", "D", "F"}
        and not message.get("policy_gaps"),
        "Expected an independent graded message.",
    )
    for score in (policy, message):
        number = score["score"]
        _require(type(number) is int and _MIN <= number <= _MAX, "Invalid QuScore.")
    return {
        "policy": {
            "quscore": str(policy["score"]),
            "quscore_status": "provisional",
            "quscore_method": "email-policy-v3",
            "quscore_policy_gaps": _DANE,
        },
        "message": {
            "quscore": str(message["score"]),
            "quscore_status": message["status"],
            "quscore_method": "email-v2",
            "quscore_rating": message["rating"],
        },
    }


def _csv_rows() -> list[dict[str, Any]]:
    """The standard Description must survive an importer discarding all extension columns."""
    rows = []
    for row in csv.DictReader(sys.stdin):
        _require(len(row) == _COLUMNS and bool(row["evidence_ids"]), "CSV schema or links lost.")
        suffix = row["Description"].rsplit(" [", 1)[1].removesuffix("]")
        tags = dict(part.split(":", 1) for part in suffix.split(" | ") if ":" in part)
        number, grade = row["quscore_score"], row["quscore_rating"]
        _require(tags["QuScore"] == (f"{number}/{grade}" if grade else number), "CSV score lost.")
        tags["quscore"] = number
        if grade:
            tags["quscore_rating"] = grade
        rows.append(tags)
    return rows


def _cbom_rows() -> list[dict[str, Any]]:
    """Both the root and child algorithms can own finding properties."""
    doc = json.load(sys.stdin)
    rows: dict[str, dict[str, Any]] = {}
    for component in [doc["metadata"]["component"], *doc.get("components", [])]:
        for prop in component.get("properties", []):
            key, _, name = prop["name"].rpartition(".")
            if key.startswith("qureddy:finding.") and (
                name.startswith("quscore") or name == "evidence_id"
            ):
                rows.setdefault(key, {})[name] = prop["value"]
    _require(all(row.get("evidence_id") for row in rows.values()), "Missing CBOM evidence.")
    return list(rows.values())


def _event(kind: str, event: dict[str, Any]) -> dict[str, Any]:
    if kind == "ocsf":
        entries = event["enrichments"]
        _require(any(e["data"].get("evidence_ids") for e in entries), "Missing OCSF evidence.")
        (score,) = [e["data"] for e in entries if e["type"] == "qureddy_assessment"]
        return dict(score)
    if kind == "nuclei":
        row = {k.removeprefix("qureddy:"): v for k, v in event["meta"].items()}
    else:
        row = event["info"]["metadata"]
    _require(bool(row["evidence_ids"]), "Missing event evidence.")
    return row


def _compare(
    kind: str, rows: list[dict[str, Any]], expected: dict[str, dict[str, str]]
) -> dict[str, int]:
    """Match every finding to its own score, including the absence of a withheld grade."""
    counts = {"policy": 0, "message": 0}
    for row in rows:
        scope = row["quscore_scope"]
        counts[scope] += 1
        fields = expected[scope]
        for key in fields.keys() | {"quscore_rating", "quscore_policy_gaps"}:
            actual = str(row[key]) if key in row else None
            _require(actual == fields.get(key), f"{kind} assessment mismatch in {key}.")
    _require(all(counts.values()), f"{kind} missing message or policy rows.")
    return counts


def _run(kind: str, zone: str, arg: str) -> None:
    if kind == "zone":
        _check_zone(zone, arg)
        return
    if kind == "jsonl":
        events = [json.loads(line) for line in sys.stdin]
        summary = events.pop()
        _require(summary["type"] == "scan_summary", "Missing JSONL summary.")
        expected = _reference(summary, zone)
        counts = _compare(kind, [_event(kind, e) for e in events], expected)
        _require(len(events) == summary["finding_count"], "JSONL finding count mismatch.")
        print(json.dumps([expected, counts], separators=(",", ":")))
        print(
            f"jsonl  PASS  Policy {expected['policy']['quscore']} provisional ({_DANE}), "
            f"message {expected['message']['quscore']} {expected['message']['quscore_rating']}",
            file=sys.stderr,
        )
        return
    if kind == "csv":
        rows = _csv_rows()
    elif kind == "cbom":
        rows = _cbom_rows()
    else:
        rows = [_event(kind, json.loads(line)) for line in sys.stdin]
    expected, reference = json.loads(arg)
    counts = _compare(kind, rows, expected)
    _require(counts == reference, f"{kind} scoped counts differ from JSONL.")
    print(f"{kind:6} PASS  {counts['policy']} policy rows, {counts['message']} message rows")


if __name__ == "__main__":
    try:
        _run(*sys.argv[1:])
    except AttributeError, IndexError, KeyError, OSError, TypeError, ValueError, csv.Error:
        raise SystemExit("Missing or malformed local configuration or live score output.") from None
