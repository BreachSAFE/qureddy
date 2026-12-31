# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Two saved routes and policy → one CBOM → scores trace to their own subjects."""

from __future__ import annotations

import json
from io import StringIO
from pathlib import Path
from typing import TYPE_CHECKING

from qureddy.output.cbom import render_cbom
from qureddy.scanners.email.report import import_email
from tests.conformance.harness import official_errors, semantic_errors

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult

_DELIVERY = Path(__file__).parent / "fixtures/email/delivery.json"


def _capture(tmp_path: Path, *, reverse: bool = False) -> ScanResult:
    """Control two views of one signed message while varying only delivery and group."""
    hybrid = json.loads(_DELIVERY.read_bytes())["local"]
    classical = json.loads(_DELIVERY.read_bytes())["local"]
    classical["run_id"] = "1" * 32
    classical["transport"]["group"] = "X25519"
    dns = {
        "name": "qureddy.test",
        "rrtype": "TXT",
        "source": "lab",
        "values": [hybrid["policy"]["spf"], "unrelated-private-record"],
        "observed_at": hybrid["transport"]["utc"],
    }
    payload = {
        "domain": dns["name"],
        "dns": [dns],
        "deliveries": [classical, hybrid] if reverse else [hybrid, classical],
        "postmaster": {"domain": dns["name"], "compliance": {"ENCRYPTION": "COMPLIANT"}},
    }
    path = tmp_path / "batch.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return import_email(None, path)


def _render(scan: ScanResult) -> str:
    out = StringIO()
    render_cbom(scan, out, reproducible=True)
    return out.getvalue()


def test_cbom_traceable_scores_without_merging_shared_algorithms(tmp_path: Path) -> None:
    scan = _capture(tmp_path)
    raw = _render(scan)
    assert raw == _render(_capture(tmp_path, reverse=True))
    doc = json.loads(raw)
    assert not official_errors(doc)
    assert not semantic_errors(doc)
    (method,) = (item for item in doc["components"] if item["name"] == "rsa-sha256")
    parts = {p["name"]: p["value"] for p in method["properties"]}
    assert parts["qureddy:signature.authentication"] == "RSA-PKCS1-1.5"
    assert parts["qureddy:signature.digest"] == "SHA-256"
    fields = {row["name"]: row["value"] for row in doc["metadata"]["properties"]}
    assert fields["qureddy:scan.quscore"] == "640"
    assert {score.score for score in scan.summary.delivery_scores.values()} == {640, 725}
    for index, item in enumerate(scan.evidence):
        prefix = f"qureddy:email.evidence/{index:04d}."
        assert fields[prefix + "id"] == item.id
        assert fields[prefix + "asset_id"] == item.asset_id
        if item.dns:
            assert json.loads(fields[prefix + "dns"]) == item.dns.model_dump(
                mode="json", exclude_none=True
            )
        if score := scan.summary.delivery_scores.get(item.id):
            assert json.loads(fields[prefix + "delivery_score"]) == score.model_dump(mode="json")
        else:
            assert prefix + "delivery_score" not in fields
    assert "unrelated-private-record" not in raw


def test_cbom_uses_scoped_finding_properties_for_mixed_sources(tmp_path: Path) -> None:
    scan = _capture(tmp_path)
    doc = json.loads(_render(scan))
    subjects = [*doc["components"], doc["metadata"]["component"]]
    props = {p["name"]: p["value"] for subject in subjects for p in subject.get("properties", [])}
    for finding in scan.findings:
        prefix = f"qureddy:finding.{finding.finding_hash}."
        assert props[prefix + "asset_id"] == finding.asset_id
        expected = scan.quscore_metadata_for(finding)
        assert props[prefix + "quscore_scope"] == expected["quscore_scope"]
        assert props[prefix + "quscore_status"] == expected["quscore_status"]
        if "quscore" not in expected:
            assert prefix + "quscore" not in props
        else:
            assert props[prefix + "quscore"] == str(expected["quscore"])


def test_single_delivery_has_no_redundant_evidence_asset_links() -> None:
    """The bundle checker pins the single-domain property contract."""
    scan = import_email(None, _DELIVERY)
    props = json.loads(_render(scan))["metadata"]["properties"]
    names = {row["name"] for row in props if row["name"].startswith("qureddy:email.evidence/")}
    assert not any(name.endswith(".asset_id") for name in names)
