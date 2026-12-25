# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved SMTP routes → DANE findings → consistent evidence across exports (#1677)."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

import pytest

from qureddy.core.models import ScanResult
from tests.test_email_exports import _export

_PROFILE = Path(__file__).parent / "fixtures/email/profiles/qureddy.test.json"
_SMTP = "_25._tcp.mx.qureddy.test"
_BACKUP = "_25._tcp.mail.qureddy.test"
_IMPLICIT = "_25._tcp.qureddy.test"
_UNRELATED = "_25._tcp.a.qureddy.test"


def _capture(tmp_path: Path, mode: str) -> Path:
    profile = json.loads(_PROFILE.read_bytes())
    rows = profile["dns"]
    mx = next(row for row in rows if row["rrtype"] == "MX")
    tlsa = next(row for row in rows if row["rrtype"] == "TLSA")
    rows.append({**tlsa, "name": _UNRELATED, "dnssec": "insecure"})
    if mode in {"multiple", "reversed"}:
        mx["values"].append("20 mail.qureddy.test.")
        rows.append({**tlsa, "name": _BACKUP})
        if mode == "reversed":
            rows.reverse()
    elif mode == "implicit":
        mx.update(status="nodata", values=[])
        tlsa["name"] = _IMPLICIT
    elif mode == "null":
        mx.update(values=["0 ."])
    elif mode == "failed":
        mx.update(status="error", values=[], dnssec="indeterminate")
    elif mode == "negative":
        tlsa.update(status="nodata", values=[])
    elif mode == "absent":
        rows.remove(tlsa)
    path = tmp_path / "saved.json"
    path.write_text(json.dumps(profile))
    return path


def _cbom_refs(path: Path, digest: str) -> list[str]:
    metadata = json.loads(_export("cbom", "--offline", path=path))["metadata"]
    ids = {p["name"]: p["value"] for p in metadata["properties"]}
    refs = [
        item["value"]
        for item in metadata["component"]["properties"]
        if item["name"] == f"qureddy:finding.{digest}.evidence_id"
    ]
    return [ids[f"qureddy:email.{ref}.id"] for ref in refs]


@pytest.mark.parametrize(
    ("mode", "state", "owners"),
    [
        ("explicit", "observed", [_SMTP]),
        ("multiple", "observed", [_SMTP, _BACKUP]),
        ("reversed", "observed", [_SMTP, _BACKUP]),
        ("implicit", "observed", [_IMPLICIT]),
        ("null", "not_applicable", []),
        ("failed", "unassessed", []),
        ("negative", "missing", [_SMTP]),
        ("absent", "unassessed", []),
    ],
)
def test_dane_evidence_exports(tmp_path: Path, mode: str, state: str, owners: list[str]) -> None:
    path = _capture(tmp_path, mode)
    scan = json.loads(_export("json", "--offline", path=path))
    (dane,) = [item for item in scan["findings"] if item["rule_id"] == "email.dane"]
    assert dane["finding_type"] == f"email.dane.{state}"
    dns = {item["id"]: item["dns"] for item in scan["evidence"] if item.get("dns")}
    assert any(record["name"] == _UNRELATED for record in dns.values())
    refs = dane["evidence_ids"]
    expected = [("MX", "qureddy.test"), *(("TLSA", name) for name in owners)]
    assert sorted((dns[key]["rrtype"], dns[key]["name"]) for key in refs) == sorted(expected)
    digest = dane["finding_hash"]
    stream = _export("jsonl", "--offline", path=path)
    events = [json.loads(line) for line in stream.splitlines()]
    (event,) = [row for row in events if row.get("finding_hash") == digest]
    assert event["info"]["metadata"]["evidence_ids"] == refs
    assert _cbom_refs(path, digest) == refs
    rows = csv.DictReader(io.StringIO(_export("csv", "--offline", path=path)))
    (row,) = [item for item in rows if item["finding_hash"] == digest]
    assert row["evidence_ids"].split() == refs
    assert row["evidence_id"] in refs
    result = ScanResult.model_validate(scan)
    finding = next(item for item in result.findings if item.rule_id == "email.dane")
    primary = finding.primary_evidence({item.id: item for item in result.evidence})
    assert primary
    assert primary.id == row["evidence_id"]
    if state == "observed":
        factors = scan["summary"]["quscore"]["factors"]
        (source,) = [f["source"] for f in factors if f["source"] in refs]
        assert dns[source]["name"] in owners
        assert row["evidence_id"] == source
