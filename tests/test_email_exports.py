# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved receipt → independent exports → matching findings and evidence links."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from qureddy.cli import app
from qureddy.core.models import EmailDomainTarget, ScanResult, ScanTarget
from qureddy.output.nuclei_jsonl import NucleiEvent
from tests._email_score import assert_email_score
from tests.conformance.harness import official_errors, semantic_errors

_RECEIPT = Path(__file__).parent / "fixtures/email/delivery.json"


def _export(fmt: str, *args: str, path: Path = _RECEIPT) -> str:
    result = CliRunner().invoke(
        app, ["scan", "email", "qureddy.test", "--evidence", str(path), "--format", fmt, *args]
    )
    assert result.exit_code == 0, result.output
    assert not result.stderr
    return result.stdout


@pytest.fixture
def mixed_verdicts(tmp_path: Path) -> Path:
    """Reproduce #1591 by varying only the signature digest and verifier result."""
    raw = json.loads(_RECEIPT.read_bytes())
    passed = raw["local"]["dkim"]
    failed = dict(passed, signature_sha256="f" * 64, verified=False, reason="bad_signature")
    raw["local"]["dkim"] = [passed, failed]
    path = tmp_path / "mixed.json"
    path.write_text(json.dumps(raw))
    return path


def _dkim_rows(path: Path) -> list[dict[str, str]]:
    rows = csv.DictReader(io.StringIO(_export("csv", path=path)))
    return [row for row in rows if row["rule_id"] == "email.dkim.signature"]


@pytest.mark.parametrize("reverse", [False, True])
def test_dkim_csv_keeps_both_verdicts(mixed_verdicts: Path, reverse: bool) -> None:
    """Replay an independent export in the opposite order with a fresh scan ID."""
    rows = _dkim_rows(mixed_verdicts)
    replay = _dkim_rows(mixed_verdicts)
    assert len(rows) == len(replay) == 2
    assert rows[0]["scan_id"] != replay[0]["scan_id"]
    if reverse:
        rows.reverse()
    else:
        replay.reverse()
    imports = rows + replay
    assert len({row["Resource ID"] for row in imports}) == 1
    # archerysec/archerysec@f5d2de7 prisma_cloud_csv.py uses these four columns.
    fields = ("Policy Name", "Policy Severity", "Cloud Account Id", "Resource ID")
    first: dict[tuple[str, ...], str] = {}
    for row in imports:
        first.setdefault(tuple(row[field] for field in fields), row["Description"])
    assert len(first) == 2
    assert any("bad_signature" in text for text in first.values())
    assert any("reported success" in text for text in first.values())


def test_dkim_verdict_links(mixed_verdicts: Path) -> None:
    """Two outcomes share one key while each finding points to its own signature."""
    scan = json.loads(_export("json", path=mixed_verdicts))
    findings = {f["finding_hash"]: f for f in scan["findings"] if f.get("dkim")}
    assert len(scan["assets"]) == 1
    assert len(findings) == 2
    assert {f["dkim"]["verdict"] for f in findings.values()} == {"pass", "fail"}
    rows = _dkim_rows(mixed_verdicts)
    assert {row["finding_hash"] for row in rows} == set(findings)
    for row in rows:
        finding = findings[row["finding_hash"]]
        assert row["evidence_id"] == finding["evidence_ids"][0]
        assert finding["dkim"]["verdict"] in row["Policy Name"]
    events = [json.loads(line) for line in _export("nuclei", path=mixed_verdicts).splitlines()]
    signatures = [event for event in events if "qureddy:dkim" in event["meta"]]
    assert {e["template-id"] for e in signatures} == {f"email.dkim.signature:{h}" for h in findings}
    for event in signatures:
        meta = event["meta"]
        finding = findings[meta["qureddy:finding_hash"]]
        assert meta["qureddy:dkim"] == finding["dkim"]
        assert meta["qureddy:evidence_ids"] == finding["evidence_ids"]


def test_dkim_cbom_verdict_links(mixed_verdicts: Path) -> None:
    """A shared algorithm and key must not obscure which signature failed."""
    bom = json.loads(_export("cbom", path=mixed_verdicts))
    assert not official_errors(bom)
    assert not semantic_errors(bom)
    assert sum("DKIM" in c["name"] for c in bom["components"]) == 1
    algorithm = next(c for c in bom["components"] if c["name"] == "rsa-sha256")
    properties = {p["name"]: p["value"] for p in algorithm["properties"]}
    metadata = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
    for row in _dkim_rows(mixed_verdicts):
        prefix = f"qureddy:finding.{row['finding_hash']}"
        ref = properties[f"{prefix}.evidence_id"]
        assert metadata[f"qureddy:email.{ref}.id"] == row["evidence_id"]
        saved = json.loads(metadata[f"qureddy:email.{ref}.dkim"])
        assert properties[f"{prefix}.dkim.verdict"] == ("pass" if saved["verified"] else "fail")


def test_dkim_csv_replay_and_rotation(tmp_path: Path) -> None:
    """Per-delivery details and DNS case stay out of the policy name. Rotation changes it."""
    (original,) = _dkim_rows(_RECEIPT)
    raw = json.loads(_RECEIPT.read_bytes())
    sig = raw["local"]["dkim"]
    sig.update(
        domain="QUREDDY.test",
        selector="Delivery",
        signature_sha256="e" * 64,
        message_sha256="a" * 64,
        verified_at="2026-12-24T22:00:00Z",
    )
    path = tmp_path / "delivery.json"
    path.write_text(json.dumps(raw))
    (replay,) = _dkim_rows(path)
    assert replay["evidence_id"] != original["evidence_id"]
    assert replay["finding_hash"] == original["finding_hash"]
    assert replay["Policy Name"] == original["Policy Name"]
    assert replay["Cloud Account Id"] == replay["asset_id"] == original["Cloud Account Id"]
    sig["public_key"]["spki_sha256"] = "d" * 64
    path.write_text(json.dumps(raw))
    (rotated,) = _dkim_rows(path)
    assert rotated["Resource ID"] == replay["Resource ID"]
    assert rotated["Policy Name"] != replay["Policy Name"]


def test_cbom_inventory() -> None:
    """One saved message yields a historical key, signature and scoped TLS session."""
    raw = _export("cbom", "--deterministic")
    assert raw == _export("cbom", "--deterministic")
    doc = json.loads(raw)
    assert not official_errors(doc)
    assert not semantic_errors(doc)
    assert doc["metadata"]["component"]["name"] == "qureddy.test"
    assert "qureddy:target.port" not in raw
    assert ":None" not in raw
    assets = {item["name"]: item for item in doc["components"]}
    sig = assets["rsa-sha256"]
    assert sig["cryptoProperties"]["algorithmProperties"]["classicalSecurityLevel"] == 112
    assert "email.dkim.signature" in sig["evidence"]["occurrences"][0]["additionalContext"]
    key = assets["RSA-2048 DKIM delivery._domainkey.qureddy.test"]
    props = key["cryptoProperties"]["relatedCryptoMaterialProperties"]
    assert props["size"] == 2048
    assert props["type"] == "public-key"
    assert props["algorithmRef"] == sig["bom-ref"]
    assert "state" not in props
    assert "value" not in props
    tls = assets["TLSv1.3"]["cryptoProperties"]["protocolProperties"]
    assert tls["cipherSuites"][0]["tlsGroups"] == ["X25519MLKEM768"]
    assert tls["cipherSuites"][0]["name"] == "TLS_AES_256_GCM_SHA384"
    assert not doc.get("vulnerabilities")


def test_nuclei_and_cbom_agree() -> None:
    """DefectDojo preserves descriptions even when it ignores custom event metadata."""
    events = [json.loads(line) for line in _export("nuclei").splitlines()]
    cbom = _export("cbom")
    assert len(events) == len({row["template-id"] for row in events}) == 2
    for event in events:
        assert NucleiEvent.model_validate(event).host == "qureddy.test"
        assert event["matched-at"] == "qureddy.test"
        assert "port" not in event
        assert event["info"]["severity"] == "info"
        assert event["meta"]["qureddy:finding_hash"] in cbom
        for ref in event["meta"]["qureddy:evidence_ids"]:
            assert ref in cbom
            assert ref in event["info"]["description"]
    records = [json.loads(line) for line in _export("jsonl").splitlines()]
    assert [record["template-id"] for record in records[:-1]] == [
        event["template-id"].split(":")[0] for event in events
    ]
    assert records[-1]["type"] == "scan_summary"
    assert len(records[-1]["email_evidence"]) == 2
    assert all("port" not in record for record in records)


def test_unknown_group_preserves_observation(tmp_path: Path) -> None:
    """An absent group must leave the TLS protocol and its evidence intact."""
    data = json.loads(_RECEIPT.read_bytes())
    data["local"]["transport"]["group"] = None
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    bom = json.loads(_export("cbom", path=path))
    assert not official_errors(bom)
    assert not semantic_errors(bom)
    tls = next(item for item in bom["components"] if item["name"] == "TLSv1.3")
    assert "tls.negotiation" in tls["evidence"]["occurrences"][0]["additionalContext"]
    assert "tlsGroups" not in tls["cryptoProperties"]["protocolProperties"]["cipherSuites"][0]
    summary = json.loads(_export("json", path=path))["summary"]
    assert summary["nist_quantum_security_levels"] == [0]
    assert summary["nist_quantum_security_level_max"] == 0
    assert summary.get("nist_levels") is None


def test_empty_export_is_not_a_finding(tmp_path: Path) -> None:
    """An empty Postmaster page creates no cryptographic objects or Dojo issues."""
    data = json.loads(_RECEIPT.read_bytes())
    data["local"] = None
    data["postmaster"]["daily"] = []
    path = tmp_path / "empty.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    assert _export("nuclei", path=path) == ""
    bom = json.loads(_export("cbom", path=path))
    assert not official_errors(bom)
    assert not semantic_errors(bom)
    assert not bom.get("components")
    assert not bom.get("annotations")


@pytest.mark.parametrize("fmt", ["cbom", "nuclei", "jsonl", "markdown"])
def test_atomic_exports(fmt: str, tmp_path: Path) -> None:
    """Write reports to disk with no duplicate stdout or raw message content."""
    file = tmp_path / "report"
    assert _export(fmt, "--output", str(file)) == ""
    raw = file.read_bytes()
    assert b"rsa-sha256" in raw
    assert b"sender@" not in raw
    assert b"PRIVATE KEY" not in raw


def test_inventory_categories_are_separate_from_exchange_and_grade() -> None:
    """CRYSP takes the minimum over repeated inventory properties, including zero."""
    payload = json.loads(_export("json"))
    assert payload["summary"]["nist_quantum_security_levels"] == [0, 3]
    assert payload["summary"]["nist_quantum_security_level_max"] == 3
    scan = ScanResult.model_validate(payload)
    assert_email_score(scan, "delivery", "graded")
    bom = json.loads(_export("cbom"))
    props = bom["metadata"]["properties"]
    categories = [
        p["value"] for p in props if p["name"] == "qureddy:scan.nist_quantum_security_level"
    ]
    assert sorted(categories) == ["0", "3"]
    values = {p["name"]: p["value"] for p in props}
    assert values["qureddy:scan.nist_quantum_security_level_max"] == "3"
    assert not any(name.startswith("qureddy:scan.nist.") for name in values)
    assert payload["summary"].get("nist_levels") is None
    session = next(e for e in payload["evidence"] if e["evidence_type"] == "tls.negotiation")
    assert session["negotiated_group"] == "X25519MLKEM768"
    assert session["nist_quantum_security_level"] == 3
    summary = json.loads(_export("jsonl").splitlines()[-1])
    assert summary.get("nist_levels") is None
    assert summary["nist_quantum_security_levels"] == [0, 3]
    assert summary["quscore"] == payload["summary"]["quscore"]
    assert summary["quscore_reason"] == scan.summary.quscore_reason
    score = summary["quscore"]
    assert values["qureddy:scan.quscore"] == str(score["score"])
    assert values["qureddy:scan.quscore_rating"] == score["rating"]
    assert values["qureddy:scan.quscore_method"] == score["method"]
    assert values["qureddy:scan.quscore_scope"] == score["scope"]
    assert values["qureddy:scan.quscore_reason"] == scan.summary.quscore_reason
    rich = _export("rich4")
    assert "NIST inventory" in rich
    assert "NIST best offered" not in rich
    assert "NIST floor" not in rich


@pytest.mark.parametrize("port", [None, 0, 65536])
def test_transport_target_still_requires_a_real_port(port: int | None) -> None:
    """Email must not loosen endpoint validation, even on model deserialization."""
    data: dict[str, str | int | None] = {
        "host": "qureddy.test",
        "original_input": "qureddy.test",
        "sni": None,
        "locator": "tls://qureddy.test:443",
    }
    if port is not None:
        data["port"] = port
    with pytest.raises(ValidationError) as exc:
        ScanTarget.model_validate(data)
    assert any(error["loc"] == ("port",) for error in exc.value.errors())


def test_domain_target_rejects_transport_fields() -> None:
    """A signed domain has no connection port, even when its receipt mentions SMTP."""
    fields = {
        "host": "qureddy.test",
        "original_input": "qureddy.test",
        "locator": "email://qureddy.test",
    }
    domain = EmailDomainTarget.model_validate(fields)
    assert domain.port is None
    assert domain.transport_fields() == {}
    for field, value in (("port", 587), ("sni", "mx.qureddy.test"), ("starttls_mode", "smtp")):
        with pytest.raises(ValidationError):
            EmailDomainTarget.model_validate({**fields, field: value})
