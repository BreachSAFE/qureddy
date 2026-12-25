# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved SMTP outcomes → scoped evidence → JSONL, Rich and CycloneDX."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from qureddy.cli import app
from qureddy.core.email_policy import DeliveryContext
from qureddy.scanners.email.report import import_email
from tests._email_score import assert_email_score
from tests.conformance.harness import official_errors, semantic_errors

_RECEIPT = Path(__file__).parent / "fixtures/email/delivery.json"
_DOMAIN = "qureddy.test"


def _receipt(tmp_path: Path, fields: dict[str, object], *, signed: bool = False) -> Path:
    """Vary the captured session because only a successful connection is on file."""
    local = json.loads(_RECEIPT.read_bytes())["local"]
    session = local["transport"]
    for name in ("tls", "cipher", "group"):
        del session[name]
    session.update(fields)
    if not signed:
        local = {"author_domain": _DOMAIN, "run_id": local["run_id"], "transport": session}
    path = tmp_path / "session.json"
    path.write_text(json.dumps({"local": local}), encoding="utf-8")
    return path


def _export(path: Path, fmt: str) -> str:
    result = CliRunner().invoke(
        app, ["scan", "email", _DOMAIN, "--evidence", str(path), "--format", fmt]
    )
    assert result.exit_code == 0, result.output
    assert not result.stderr
    return result.stdout


@pytest.mark.parametrize(
    ("fields", "label", "coverage", "status"),
    [
        ({"outcome": "plaintext"}, "Plaintext", "complete", "adverse"),
        ({"outcome": "starttls_unavailable"}, "STARTTLS unavailable", "complete", "adverse"),
        (
            {"outcome": "starttls_failed", "mode": "starttls"},
            "STARTTLS failed",
            "complete",
            "adverse",
        ),
        (
            {"outcome": "encrypted", "tls": "TLSv1.3", "group": "X25519MLKEM768"},
            "Encrypted",
            "partial",
            "limited",
        ),
        (
            {"outcome": "encrypted", "cipher": "TLS_AES_256_GCM_SHA384"},
            "Encrypted",
            "partial",
            "limited",
        ),
        ({"tls": "TLSv1.3"}, "Unknown", "partial", "limited"),
        ({}, "Unknown", "partial", "insufficient"),
    ],
)
def test_no_negotiation_claim(
    tmp_path: Path, fields: dict[str, object], label: str, coverage: str, status: str
) -> None:
    """Unconfirmed parameters never create a cipher, group, NIST level or TLS component."""
    path = _receipt(tmp_path, fields)
    scan = import_email(_DOMAIN, path)
    (item,) = scan.evidence
    (finding,) = scan.findings
    assert item.evidence_type == "email.delivery"
    assert item.observation_type.value == "observed"
    assert item.protocol == finding.protocol == "email"
    assert item.protocol_version is item.cipher_suite is item.negotiated_group is None
    assert finding.protocol_version is finding.negotiated_group is None
    assert item.nist_quantum_security_level is finding.nist_quantum_security_level is None
    score = assert_email_score(scan, "transport", "graded" if fields else "ungraded")
    assert score.smtp_tls_points is None
    if status == "adverse":
        assert score.score == 300
    assert score.status == status
    assert not scan.summary.nist_quantum_security_levels
    assert finding.evidence_ids == (item.id,)
    assert label in finding.description
    assert isinstance(item.email, DeliveryContext)
    assert item.email.transport
    assert item.email.transport.outcome == fields.get("outcome", "unknown")
    states = {r.scope: r.state.value for r in scan.coverage}
    assert states["SMTP session"] == coverage
    assert states["DKIM"] == states["MTA-STS policy"] == states["DANE association"] == "not_run"
    lines = [json.loads(line) for line in _export(path, "jsonl").splitlines()]
    assert lines[-1]["email_evidence"] == [item.model_dump(mode="json")]
    rich = _export(path, "rich4")
    assert label in rich
    assert "None" not in rich
    if label != "Plaintext":
        assert "plaintext" not in rich.lower()
    _assert_no_tls_components(path, item.email.transport.model_dump(mode="json", exclude_none=True))


def _assert_no_tls_components(path: Path, transport: dict[str, object]) -> None:
    """A partial transport remains context even when the CBOM has no crypto components."""
    bom = json.loads(_export(path, "cbom"))
    assert not official_errors(bom)
    assert not semantic_errors(bom)
    assert not bom.get("components")
    (context,) = [
        p["value"] for p in bom["metadata"]["properties"] if p["name"].endswith(".context")
    ]
    assert json.loads(context)["transport"] == transport


@pytest.mark.parametrize(
    "fields",
    [
        {"outcome": "plaintext", "tls": "TLSv1.2"},
        {"outcome": "plaintext", "mode": "implicit"},
        {"outcome": "plaintext", "certificate_validation": "pass"},
        {"outcome": "starttls_failed", "cipher": "TLS_AES_256_GCM_SHA384"},
        {"outcome": "starttls_unavailable", "group": "X25519MLKEM768"},
        {"outcome": "starttls_failed", "mode": "implicit"},
        {"outcome": "unknown", "tls": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384"},
        {"outcome": "failed"},
        {"tls": "plaintext", "cipher": "none"},
        {"mode": "implicit", "starttls_advertised": True},
        {"certificate_validated_at": "2026-12-24T21:53:53Z"},
    ],
)
def test_contradictory_session(tmp_path: Path, fields: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        import_email(_DOMAIN, _receipt(tmp_path, fields))


def test_session_independent_of_signature_and_certificate(tmp_path: Path) -> None:
    """A certificate error can end an upgrade without altering DKIM or creating KEX."""
    fields = {
        "outcome": "starttls_failed",
        "receiver_host": "mx.example",
        "role": "relay",
        "mode": "starttls",
        "certificate_validation": "fail",
        "certificate_validator": "relay.test",
        "certificate_validated_at": "2026-12-24T21:53:54Z",
        "requiretls_requested": True,
        "starttls_advertised": True,
    }
    path = _receipt(tmp_path, fields, signed=True)
    scan = import_email(_DOMAIN, path)
    assert scan.summary.nist_quantum_security_levels == (0,)
    assert scan.summary.nist_levels is None
    assert scan.evidence[0].evidence_type == "email.dkim.signature"
    assert scan.evidence[0].classical_security_level == 112
    assert scan.evidence[1].evidence_type == "email.delivery"
    states = {r.scope: r.state.value for r in scan.coverage}
    assert states["SMTP certificate"] == states["SMTP session"] == "complete"
    rich = _export(path, "rich4")
    assert "mx.example" in rich
    assert "relay.test" in rich
    assert "STARTTLS failed" in rich
    assert "REQUIRETLS requested" in rich
    assert "REQUIRETLS offered" not in rich
    bom = json.loads(_export(path, "cbom"))
    assert {c["name"] for c in bom["components"]} == {
        "rsa-sha256",
        "RSA-2048 DKIM delivery._domainkey.qureddy.test",
    }


@pytest.mark.parametrize("change", ["none", "with_route", "unexamined", "unsigned", "no_session"])
def test_session_coverage_depends_only_on_session(tmp_path: Path, change: str) -> None:
    """Vary accompanying records while keeping the exact same saved negotiation."""
    data = json.loads(_RECEIPT.read_bytes())
    local = data["local"]
    if change == "with_route":
        local["route"] = {
            "recipient_domain": "recipient.test",
            "mx": "mx.recipient.test",
            "observed_at": "2026-12-23T12:00:00Z",
            "sts_id": "policy",
        }
    elif change in {"unexamined", "unsigned"}:
        signer = local.pop("dkim")
        local.update(author_domain=signer["from_domain"], message_sha256=signer["message_sha256"])
        if change == "unsigned":
            local["dkim"] = []
    elif change == "no_session":
        del local["transport"]
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    scan = import_email(_DOMAIN, path)
    (row,) = [r for r in scan.coverage if r.scope == "SMTP session"]
    assert row.state.value == ("not_run" if change == "no_session" else "complete")
    expected = "email.delivery" if change == "no_session" else "tls.negotiation"
    assert scan.evidence[-1].evidence_type == expected


def test_session_alone_scores_only_the_negotiation(tmp_path: Path) -> None:
    """A complete saved hop supplies no signing, certificate or endpoint sweep evidence."""
    fields = json.loads(_RECEIPT.read_bytes())["local"]["transport"]
    scan = import_email(_DOMAIN, _receipt(tmp_path, fields))
    score = assert_email_score(scan, "transport", "graded")
    assert {f.category.value for f in score.factors} == {
        "pq_kex",
        "protocol",
        "cipher",
    }


def test_submission_without_group_matches_explicit_null(tmp_path: Path) -> None:
    """The cipher identifies a negotiation but supplies no exchange category."""
    fields = {
        "tls": "TLSv1.3",
        "cipher": "TLS_AES_256_GCM_SHA384",
        "role": "submission",
        "mode": "implicit",
        "outcome": "encrypted",
        "certificate_validation": "unchecked",
        "receiver_host": "submission.test",
    }
    path = _receipt(tmp_path, fields)
    scan = import_email(_DOMAIN, path)
    explicit_null = import_email(_DOMAIN, _receipt(tmp_path, {**fields, "group": None}))
    assert scan.evidence == explicit_null.evidence
    (item,) = scan.evidence
    assert item.evidence_type == "tls.negotiation"
    assert item.negotiated_group is None
    assert isinstance(item.email, DeliveryContext)
    assert item.email.transport
    assert item.email.transport.role == "submission"
    assert item.email.transport.mode == "implicit"
    assert scan.summary.nist_levels is None
    assert not scan.summary.nist_quantum_security_levels
    score = assert_email_score(scan, "transport", "graded")
    assert score.score == 550
    assert {f.category.value for f in score.factors} == {"protocol", "cipher"}
    assert score == explicit_null.summary.quscore
    states = {r.scope: r.state.value for r in scan.coverage}
    assert states["SMTP session"] == "complete"
    assert states["SMTP certificate"] == states["MTA-STS policy"] == "not_run"


def test_policy_without_transport_has_no_session_claim(tmp_path: Path) -> None:
    """Independent MX evidence has its own source time and no implied delivery."""
    local = {
        "author_domain": _DOMAIN,
        "run_id": "a" * 32,
        "route": {
            "observed_at": "2026-12-24T12:00:00Z",
            "mx": "mx.qureddy.test",
            "recipient_domain": _DOMAIN,
            "sts_id": "example",
        },
    }
    path = tmp_path / "policy.json"
    path.write_text(json.dumps({"local": local}), encoding="utf-8")
    scan = import_email(_DOMAIN, path)
    states = {r.scope: r.state.value for r in scan.coverage}
    assert states["SMTP session"] == states["SMTP certificate"] == "not_run"
    assert states["MTA-STS policy"] == "partial"
    assert assert_email_score(scan, "policy", "graded").score == 325
    assert "No SMTP session supplied" in scan.findings[0].description
    assert scan.findings[0].rule_id == "email.delivery"
    assert not json.loads(_export(path, "cbom")).get("components")


@pytest.mark.parametrize(
    "fields",
    [
        {"requiretls_requested": True},
        {"requiretls_requested": False},
        {"requiretls_phase": "pre_tls"},
        {"mode": "implicit", "requiretls_advertised": True, "requiretls_phase": "pre_tls"},
        {"outcome": "plaintext", "requiretls_advertised": True, "requiretls_phase": "post_tls"},
        {
            "outcome": "starttls_failed",
            "requiretls_advertised": False,
            "requiretls_phase": "post_tls",
        },
        {
            "outcome": "starttls_unavailable",
            "requiretls_advertised": True,
            "requiretls_phase": "post_tls",
        },
    ],
)
def test_requiretls_claim_needs_its_scope(tmp_path: Path, fields: dict[str, object]) -> None:
    """Requests describe a particular message. An EHLO observation needs a possible phase."""
    with pytest.raises(ValidationError):
        import_email(_DOMAIN, _receipt(tmp_path, fields))


@pytest.mark.parametrize(
    ("fields", "expected_phase"),
    [
        ({"outcome": "plaintext"}, None),
        ({"outcome": "starttls_failed", "requiretls_phase": "pre_tls"}, "pre_tls"),
        ({"outcome": "encrypted", "mode": "starttls", "requiretls_phase": "post_tls"}, "post_tls"),
    ],
)
def test_requiretls_advertisement_preserves_phase(
    tmp_path: Path, fields: dict[str, object], expected_phase: str | None
) -> None:
    """A saved advertisement has no message requirement and does not imply enforcement."""
    path = _receipt(tmp_path, {**fields, "requiretls_advertised": True})
    scan = import_email(_DOMAIN, path)
    context = scan.evidence[0].email
    assert isinstance(context, DeliveryContext)
    assert context.transport
    assert context.transport.requiretls_advertised is True
    assert context.transport.requiretls_phase == expected_phase
    assert context.transport.requiretls_requested is None
    rich = _export(path, "rich4")
    assert (expected_phase or "Unspecified") in rich
    assert "REQUIRETLS requested" not in rich


def test_required_message_can_lack_an_offer(tmp_path: Path) -> None:
    """The request survives a failed connection even if support was never advertised."""
    fields = {
        "outcome": "starttls_unavailable",
        "requiretls_phase": "pre_tls",
        "requiretls_advertised": False,
        "requiretls_requested": True,
    }
    scan = import_email(_DOMAIN, _receipt(tmp_path, fields, signed=True))
    context = scan.evidence[-1].email
    assert isinstance(context, DeliveryContext)
    assert context.message_sha256
    assert context.transport
    assert context.transport.requiretls_requested is True
    assert context.transport.requiretls_advertised is False
