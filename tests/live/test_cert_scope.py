# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""#1448 and #1957. Compare a live TLS report with an assessment of its captured public leaf."""

from __future__ import annotations

import csv
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from qureddy.output.csv_prisma import PRISMA_COLUMNS
from tests.live.bundle_checks import check_bundle
from tests.live.test_live_targets import _openssl_path
from tests.live.test_pure_pq_local import _scan_groups


def _capture(root: Path, algorithm: str) -> Path:
    """Both exchanges belong to the TLS connection, even when the leaf is post-quantum."""
    bundle = root / "tls"
    try:
        tls = _scan_groups(root, "X25519MLKEM768:X25519", bundle=bundle, key_algorithm=algorithm)
    finally:
        (root / "server.key").unlink(missing_ok=True)
    groups = {
        row["negotiated_group"]
        for row in tls["evidence"]
        if row["evidence_type"] == "tls.negotiation" and row["observation_type"] == "negotiated"
    }
    assert {"X25519MLKEM768", "X25519"} <= groups
    assert tls["summary"]["quscore"]["rating"]
    leaf = bundle / "certificates.pem"
    assert leaf.read_bytes().strip() == (root / "server.crt").read_bytes().strip()
    return leaf


def _scan_cert(source: Path, bundle: Path) -> dict[str, Any]:
    """Run the real CLI and validate every bundle against its canonical certificate facts."""
    cmd = [sys.executable, "-m", "qureddy", "scan", "cert", str(source)]
    cmd.extend(["--openssl", _openssl_path(), "--output-dir", str(bundle)])
    cmd.extend(["--format", "sarif", "--format", "ocsf"])
    run = subprocess.run(  # noqa: S603 -- current interpreter and local certificate paths.
        cmd, check=False, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60
    )
    assert run.returncode == 0, run.stderr
    report: dict[str, Any] = json.loads((bundle / "scan.json").read_bytes())
    score = report["summary"]["quscore"]
    assert score["scope"] == "certificate"
    assert score["method"] == "certificate-v2"
    axes = report["summary"]["interpretation"]["axes"]
    assert axes["protocol_hygiene"] == axes["key_exchange"] == "not_applicable"
    assert score.keys().isdisjoint(
        {
            "pq_kex_points",
            "protocol_points",
            "cipher_points",
            "clean_legacy_bonus",
            "legacy_penalty",
            "certificate_points",
            "certificate_max",
        }
    )
    _check_exports(bundle, report)
    validation = check_bundle(bundle)
    assert validation.returncode == 0, validation.stderr
    return report


def _check_csv(path: Path, ids: list[str], fields: dict[str, Any]) -> None:
    """Prisma retains score columns and scope tags even when a grade is withheld."""
    with path.open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream)
        assert reader.fieldnames == list(PRISMA_COLUMNS)
        assert len(PRISMA_COLUMNS) == 140
        rows = list(reader)
    assert sorted(row["finding_id"] for row in rows) == ids
    for row in rows:
        assert row["quscore_score"] == str(fields.get("quscore", ""))
        assert row["quscore_rating"] == fields.get("quscore_rating", "")
        assert row["quscore_reason"] == fields.get("quscore_reason", "")
        tags = row["Description"].rsplit(" [", 1)[1].removesuffix("]").split(" | ")
        for field in (
            "quscore_method",
            "quscore_scope",
            "quscore_status",
            "quscore_purpose",
            "quscore_ceiling",
        ):
            assert f"{field}:{fields[field]}" in tags
        expected = [f"{key}:{value}" for key, value in fields.items() if key.endswith("_points")]
        assert sorted(tag for tag in tags if "_points:" in tag) == sorted(expected)
        grades = [tag for tag in tags if tag.startswith("QuScore:")]
        assert grades == (
            [f"QuScore:{fields['quscore']}/{fields['quscore_rating']}"]
            if "quscore" in fields
            else []
        )


def _check_assessment(fields: dict[str, Any], summary: dict[str, Any]) -> None:
    """Keep the native method, scope, status and limitations separate from numeric eligibility."""
    score = summary["quscore"]
    for key in ("method", "scope", "status", "purpose"):
        assert fields[f"quscore_{key}"] == score[key]
    assert fields.get("quscore_ceiling") == score.get("ceiling")
    contributions = {
        f"quscore_{item['category']}_points": item["points"] for item in score["factors"]
    }
    assert {k: v for k, v in fields.items() if k.endswith("_points")} == contributions
    assert fields.get("quscore_reason") == summary.get("quscore_reason")
    assert fields.keys().isdisjoint({"quscore_certificate_points", "quscore_certificate_max"})
    if score["score"] is None:
        assert fields.keys().isdisjoint(
            {"quscore", "quscore_rating", "quscore_direction", "quscore_min", "quscore_max"}
        )
    else:
        assert fields["quscore"] == score["score"]
        assert fields["quscore_rating"] == score["rating"]
        assert fields["quscore_direction"] == "higher_is_better"
        assert (fields["quscore_min"], fields["quscore_max"]) == (300, 850)


def _check_exports(bundle: Path, report: dict[str, Any]) -> None:
    """Bind every exported grade to the original scan without trusting finding order."""
    ids = sorted(f["id"] for f in report["findings"])
    assert ids
    records = [json.loads(line) for line in (bundle / "scan.jsonl").read_bytes().splitlines()]
    assert records[-1]["type"] == "scan_summary"
    assert records[-1]["quscore"] == report["summary"]["quscore"]
    assert records[-1].get("quscore_reason") == report["summary"].get("quscore_reason")
    (run,) = json.loads((bundle / "scan.sarif").read_bytes())["runs"]
    fields = run["properties"]["qureddy:assessment"]
    _check_assessment(fields, report["summary"])
    assert run["properties"]["qureddy:assessment.locator"] == report["target"]["locator"]
    results = [result["properties"] for result in run["results"]]
    assert sorted(props["finding_id"] for props in results) == ids
    for props in results:
        assert {k: v for k, v in props.items() if k.startswith("quscore")} == fields
    events = [json.loads(line) for line in (bundle / "scan.ocsf.jsonl").read_bytes().splitlines()]
    assert sorted(event["finding_info"]["uid"] for event in events) == ids
    for event in events:
        entries = event["enrichments"]
        assert not {"risk_score", "risk_rating"}.intersection(e["type"] for e in entries)
        (entry,) = [e for e in entries if e["type"] == "qureddy_assessment"]
        assert entry["value"] == event["resources"][0]["uid"] == report["target"]["locator"]
        assert entry["data"] == fields
    _check_cbom(bundle, report, fields)
    _check_csv(bundle / "findings.csv", ids, fields)


def _check_cbom(bundle: Path, report: dict[str, Any], fields: dict[str, Any]) -> None:
    """Compare the flat SARIF fields and the CBOM's separate factor citations."""
    properties = json.loads((bundle / "scan.cdx.json").read_bytes())["metadata"]["properties"]
    flat, cited = [], []
    for item in properties:
        name, value = item["name"], item["value"]
        if name == "qureddy:scan.quscore_factors":
            cited.append(json.loads(value))
        elif name.startswith("qureddy:scan.quscore"):
            flat.append((name, value))
    assert sorted(flat) == sorted((f"qureddy:scan.{k}", str(v)) for k, v in fields.items())
    factors = report["summary"]["quscore"]["factors"]
    if factors:
        (leaf,) = report["evidence"]
        assert all(item["source"] == leaf["id"] for item in factors)
        assert cited == [{"factors": [item | {"source": "evidence/0000"} for item in factors]}]
    else:
        assert cited == []


def _check_leaf(source: Path, bundle: Path, issuer: str) -> dict[str, Any]:
    """Every role cites the captured leaf. No role describes the live handshake."""
    report = _scan_cert(source, bundle)
    (leaf,) = report["evidence"]
    score = report["summary"]["quscore"]
    assert leaf["certificate"]["signature_algorithm"] == issuer
    (signature,) = report["summary"]["signature_exposure"]
    assert signature["evidence_id"] == leaf["id"]
    assert signature["role"] == "certificate_issuer"
    assert signature["algorithm"] == issuer
    assert signature["status"] == ("post_quantum" if issuer == "ML-DSA-87" else "classical")
    assert ("forgery" in signature["description"]) == (issuer != "ML-DSA-87")
    key = "rsaEncryption" if issuer == "sha256WithRSAEncryption" else "ML-DSA-87"
    assert leaf["certificate"]["public_key_algorithm"] == key
    factors = score["factors"]
    assert {item["source"] for item in factors} == {leaf["id"]}
    assert sorted(item["category"] for item in factors) == [
        "issuer_signature",
        "key_usage",
        "subject_key",
        "validity",
    ]
    assert score["raw_score"] == 300 + sum(item["points"] for item in factors)
    rich = " ".join((bundle / "scan.rich.txt").read_text(encoding="utf-8").split())
    assert f"{score['score']} ({score['rating']}) · Certificate" in rich
    assert f"Purpose {score['purpose']}" in rich
    assert "protocol hygiene acceptable" not in rich.lower()
    return dict(score)


@pytest.fixture(scope="module")
def rsa_leaf(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Share one live RSA control with the mixed-certificate check."""
    return _capture(tmp_path_factory.mktemp("rsa-leaf"), "rsa:2048")


def test_ml_dsa_87_leaf_has_a_complete_certificate_grade(tmp_path: Path) -> None:
    leaf = _capture(tmp_path, "ML-DSA-87")
    score = _check_leaf(leaf, tmp_path / "cert", "ML-DSA-87")
    assert (score["status"], score["score"], score["rating"]) == ("assessed", 850, "A+")
    assert {item["category"]: item["points"] for item in score["factors"]} == {
        "subject_key": 200,
        "issuer_signature": 150,
        "key_usage": 100,
        "validity": 100,
    }


def test_rsa_leaf_retains_issuer_algorithm(rsa_leaf: Path, tmp_path: Path) -> None:
    score = _check_leaf(rsa_leaf, tmp_path / "cert", "sha256WithRSAEncryption")
    assert 300 <= score["score"] < 750
    assert score["rating"] in {"B", "C", "D", "F"}


def test_multiple_live_leaves_have_no_single_certificate_score(
    loopback_bundle: Path, rsa_leaf: Path, tmp_path: Path
) -> None:
    source = tmp_path / "both.pem"
    source.write_bytes(
        (loopback_bundle / "certificates.pem").read_bytes() + b"\n" + rsa_leaf.read_bytes()
    )
    report = _scan_cert(source, tmp_path / "cert")
    assert len(report["evidence"]) == 2
    score = report["summary"]["quscore"]
    assert score["status"] == "insufficient"
    assert score["score"] is score["raw_score"] is score["rating"] is None
    assert not score["factors"]


def test_single_leaf_in_directory_is_inventory(rsa_leaf: Path, tmp_path: Path) -> None:
    """Adding a second file tomorrow must not change the kind of assessment."""
    source = tmp_path / "inventory"
    source.mkdir()
    (source / "leaf.pem").write_bytes(rsa_leaf.read_bytes())
    report = _scan_cert(source, tmp_path / "result")
    assert report["evidence"][0]["certificate"]["input_kind"] == "directory"
    score = report["summary"]["quscore"]
    assert score["status"] == "insufficient"
    assert score["score"] is score["rating"] is None
    assert score["factors"] == []
