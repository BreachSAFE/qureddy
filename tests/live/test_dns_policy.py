# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Local DNS service → real CLI bundle → control attribution and export parity (#1724).

Use the operator's qureddy.test route in test-dns.json. The reserved domain
must fail closed on machines without a configured loopback service.
"""

from __future__ import annotations

import csv
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from scripts.validate_output_bundle import validate_bundle

from qureddy.scanners.common.dns_resolver import configured_resolver

_DOMAIN = "qureddy.test"
_CONTROLS = {"spf", "dmarc", "mta_sts", "tls_rpt", "dane", "caa", "dnssec"}


def _observations(report: dict[str, Any]) -> dict[str, Any]:
    """Check the six mandatory questions. Route count depends on the MX answer."""
    evidence = {row["id"]: row["dns"] for row in report["evidence"]}
    questions = {(row["name"], row["rrtype"]) for row in evidence.values()}
    assert {
        (_DOMAIN, "TXT"),
        (_DOMAIN, "MX"),
        (_DOMAIN, "CAA"),
        (f"_dmarc.{_DOMAIN}", "TXT"),
        (f"_mta-sts.{_DOMAIN}", "TXT"),
        (f"_smtp._tls.{_DOMAIN}", "TXT"),
    } <= questions
    assert all("values" not in row for row in evidence.values())
    assert any(row["status"] == "answer" for row in evidence.values())
    assert any(item["collector"] == "DNS" for item in report["coverage"])
    return evidence


def _assessment(report: dict[str, Any]) -> None:
    """Each measured control must cite an observation, including measured zeros."""
    evidence = _observations(report)
    score = report["summary"]["quscore"]
    assert (score["method"], score["scope"], score["budget"]) == ("dns-policy-v2", "dns", 600)
    factors = score["factors"]
    assert factors
    for item in factors:
        dns = evidence[item["source"]]
        if item["category"] in {"spf", "dmarc", "mta_sts", "tls_rpt"}:
            assert dns["publication"]["control"] == item["category"]
    assert sorted([item["category"] for item in factors] + score["gaps"]) == sorted(_CONTROLS)
    if all(row["dnssec"] == "indeterminate" for row in evidence.values()):
        assert "dnssec" in score["gaps"]
    _publication(report["summary"])
    _grade(score)


def _publication(summary: dict[str, Any]) -> None:
    """Account for direct controls independently of trust decisions."""
    score = summary["quscore"]
    factors = score["factors"]
    assert summary["readiness"] == "not_applicable"
    assert score["readiness_scope"] == "Outside DNS policy scope"
    assert score["coverage"] == f"{len(factors)}/7 controls assessed"
    direct = [item for item in factors if item["category"] not in {"dane", "dnssec"}]
    if len(direct) == 5:
        subtotal = sum(item["points"] for item in direct)
        assert score["publication"].startswith(f"{subtotal}/375 units")


def _grade(score: dict[str, Any]) -> None:
    """Check the 600-unit budget independently of the production formula."""
    units = sum(item["points"] for item in score["factors"])
    assert units == score["units"]
    if score["gaps"] and score["factors"]:
        assert score["status"] == "provisional"
        assert score["rating"] is None
        assert score["raw_score"] == score["score"] == 300 + (units * 550 + 300) // 600
    elif score["gaps"]:
        assert score["status"] == "insufficient"
        assert score["score"] is score["raw_score"] is score["rating"] is None
    else:
        assert score["status"] == "assessed"
        assert score["raw_score"] == score["score"] == 300 + (units * 550 + 300) // 600
        assert score["rating"]


def _exports(bundle: Path, report: dict[str, Any]) -> None:
    """Keep a report-level assessment and observations independent of the finding count."""
    sarif = bundle / "scan.sarif"
    validate_bundle(bundle, "dns", _DOMAIN, sarif)
    (run,) = json.loads(sarif.read_bytes())["runs"]
    fields = run["properties"]["qureddy:assessment"]
    rich = " ".join((bundle / "scan.rich.txt").read_text(encoding="utf-8").split())
    for item in report["evidence"]:
        if publication := item["dns"].get("publication"):
            label = publication["control"].replace("_", "-").upper()
            assert f"{label} · {publication['state']}" in rich
    cbom = json.loads((bundle / "scan.cdx.json").read_bytes())
    _scope(bundle, fields, rich, cbom["metadata"]["properties"])
    actual = {
        p["name"].removeprefix("qureddy:scan."): p["value"]
        for p in cbom["metadata"]["properties"]
        if p["name"].startswith("qureddy:scan.quscore")
        or p["name"] in {"qureddy:scan.dns_outcome", "qureddy:scan.headline"}
    }
    assert actual == {k: str(v) for k, v in fields.items()}
    ids = sorted(row["id"] for row in report["findings"])
    assert sorted(item["properties"]["finding_id"] for item in run["results"]) == ids
    _csv(bundle, ids, fields)
    _nuclei(bundle, ids, fields)
    _ocsf(bundle, ids, fields)


def _scope(bundle: Path, fields: dict[str, Any], rich: str, props: list[dict[str, str]]) -> None:
    """DNS publication can be graded without making a quantum-readiness claim."""
    assert "Unknown: REVIEW" not in rich
    assert "DNS security assessment" in rich
    for key in ("quscore_publication", "quscore_coverage"):
        assert fields[key] in rich
    for key, value in (("policy_id", "dns-policy"), ("policy_version", "2")):
        assert [p["value"] for p in props if p["name"] == f"qureddy:scan.{key}"] == [value]
    markdown = (bundle / "scan.md").read_text(encoding="utf-8")
    assert "## Coverage" in markdown
    assert "collector: DNS" in markdown


def _csv(bundle: Path, ids: list[str], fields: dict[str, Any]) -> None:
    """Zero findings must still produce the CSV header."""
    with (bundle / "findings.csv").open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream)
        assert reader.fieldnames
        assert "quscore_score" in reader.fieldnames
        rows = list(reader)
    assert sorted(row["finding_id"] for row in rows) == ids
    for row in rows:
        assert row["quscore_score"] == str(fields.get("quscore", ""))
        assert row["quscore_reason"] == fields["quscore_reason"]
        assert f"quscore_units:{fields['quscore_units']}" in row["Description"]


def _nuclei(bundle: Path, ids: list[str], fields: dict[str, Any]) -> None:
    """Only findings create Nuclei rows."""
    nuclei = [
        json.loads(line)["meta"]
        for line in (bundle / "scan.nuclei.jsonl").read_bytes().splitlines()
    ]
    assert sorted(item["qureddy:finding_id"] for item in nuclei) == ids
    for meta in nuclei:
        assert {
            k.removeprefix("qureddy:"): v
            for k, v in meta.items()
            if k.startswith("qureddy:quscore") or k in {"qureddy:dns_outcome", "qureddy:headline"}
        } == fields


def _ocsf(bundle: Path, ids: list[str], fields: dict[str, Any]) -> None:
    """OCSF retains the scoped values without generating an extra assessment event."""
    events = [json.loads(line) for line in (bundle / "scan.ocsf.jsonl").read_bytes().splitlines()]
    assert sorted(event["finding_info"]["uid"] for event in events) == ids
    # OCSF groups score fields by resource and carries the two narrative fields as metadata.
    scores = {key: value for key, value in fields.items() if key.startswith("quscore")}
    for event in events:
        entries = event["enrichments"]
        assert [e["data"] for e in entries if e["type"] == "qureddy_assessment"] == [scores]
        for key in ("dns_outcome", "headline"):
            (entry,) = [e for e in entries if e["name"] == key]
            assert entry["type"] == "metadata"
            assert entry["data"] == {key: fields[key]}


def test_dns_loopback_policy_bundle(tmp_path: Path) -> None:
    """Run one live transaction. Never substitute a public resolver for a missing route."""
    assert not Path(_DOMAIN).exists()
    assert not Path(_DOMAIN).is_symlink()
    resolver = configured_resolver(_DOMAIN)
    bundle = tmp_path / "dns"
    cmd = [sys.executable, "-m", "qureddy", "scan", "dns", _DOMAIN, "--output-dir", str(bundle)]
    cmd.extend(["-vvv", "--format", "sarif", "--format", "nuclei", "--format", "ocsf"])
    run = subprocess.run(  # noqa: S603 -- fixed module, reserved domain and local directory.
        cmd, check=False, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60
    )
    if resolver is None:
        assert run.returncode == 4, run.stderr
        assert "configured .test mail domain" in run.stderr
        assert not (bundle / "manifest.json").exists()
        return
    assert run.returncode == 0, run.stderr
    report = json.loads((bundle / "scan.json").read_bytes())
    _assessment(report)
    if not any(row["dns"].get("details") for row in report["evidence"]):
        assert "signature_exposure" not in report["summary"]
    _exports(bundle, report)
