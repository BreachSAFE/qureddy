# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Offline receipts → scoped observations → canonical email interpretation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from qureddy.core.evaluation import PostureAxes, ScanInterpretation
from qureddy.core.signature_exposure import with_signature_risk
from qureddy.core.vocabulary import AxisStatus, HndlExposure, HygieneStatus, PqcSupport, Readiness
from qureddy.scanners.email.posture import assess_email_posture
from qureddy.scanners.email.report import import_email

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult

_FIXTURES = Path(__file__).parent / "fixtures/email"
_RECEIPT = _FIXTURES / "delivery.json"
_DOMAIN = "qureddy.test"
_INBOUND = {"kind": "TLS_ENCRYPTION_RATE", "filter": 'traffic_direction="inbound"'}
_OUTBOUND = {"kind": "TLS_ENCRYPTION_RATE", "filter": 'traffic_direction="outbound"'}


_UNKNOWN_AXES = PostureAxes(
    pqc_support=PqcSupport.UNKNOWN,
    key_exchange=AxisStatus.UNKNOWN,
    authentication=AxisStatus.UNKNOWN,
    protocol_hygiene=AxisStatus.UNKNOWN,
    downgrade_resistance=AxisStatus.UNKNOWN,
)


def _local() -> dict[str, Any]:
    receipt: dict[str, dict[str, Any]] = json.loads(_RECEIPT.read_bytes())
    return receipt["local"]


def _scan(tmp_path: Path, **sources: object) -> ScanResult:
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps(sources), encoding="utf-8")
    return import_email(None, path)


def _assess(result: ScanResult) -> ScanInterpretation:
    """The pure function uses the original observations, independent of its own output."""
    original = result.model_dump_json()
    assessment = assess_email_posture(result)
    assert assessment.effective is Readiness.UNKNOWN
    base = result.summary.model_copy(update={"interpretation": assessment})
    assert with_signature_risk(base, result.summary.signature_exposure) == result.summary
    assert assessment.evidence_refs == tuple(item.id for item in result.evidence)
    assert assessment.recommended_action == assessment.display.evaluation.recommended_action
    assert assessment == ScanInterpretation.model_validate_json(assessment.model_dump_json())
    assert result.model_dump_json() == original
    return assessment


def _facts(assessment: ScanInterpretation) -> str:
    return " ".join(assessment.display.evaluation.observed_facts)


def test_delivery_interprets_one_hop_and_one_signature() -> None:
    result = import_email(None, _RECEIPT)
    assessment = _assess(result)
    assert assessment.axes == PostureAxes(
        pqc_support=PqcSupport.HYBRID_OBSERVED,
        key_exchange=AxisStatus.HYBRID,
        authentication=AxisStatus.CLASSICAL,
        protocol_hygiene=AxisStatus.UNKNOWN,
        downgrade_resistance=AxisStatus.UNKNOWN,
    )
    assert assessment.hndl_exposure is HndlExposure.PROTECTED
    assert "this hop" in assessment.display.future_quantum_risk
    assert "certificate" in assessment.recommended_action


def test_inventory_is_not_an_offered_range() -> None:
    summary = import_email(None, _RECEIPT).summary
    assert summary.nist_quantum_security_levels == (0, 3)
    levels = summary.nist_levels
    assert levels is None or levels.best_offered is levels.floor is None


def test_hop_and_signing_limits_are_visible() -> None:
    facts = _facts(_assess(import_email(None, _RECEIPT)))
    assert "Classical DKIM rsa-sha256" in facts
    assert "Imported DKIM verifier receipt" in facts
    assert "X25519MLKEM768 (NIST level 3)" in facts
    assert "SMTP peer certificate validation unknown" in facts
    assert "Receiver authentication and disposition are unknown" in facts
    assert (
        "End-to-end message encryption, downgrade resistance and other routes are unknown" in facts
    )


@pytest.mark.parametrize(
    ("group", "axis", "exposure", "level"),
    [
        ("X25519", AxisStatus.CLASSICAL, HndlExposure.AT_RISK, "NIST level 0"),
        ("ML-KEM-1024", AxisStatus.PURE_PQ, HndlExposure.PROTECTED, "NIST level 5"),
        ("opaque-group", AxisStatus.UNKNOWN, HndlExposure.UNKNOWN, "unclassified"),
    ],
)
def test_negotiated_category(
    tmp_path: Path, group: str, axis: AxisStatus, exposure: HndlExposure, level: str
) -> None:
    local = _local()
    local["transport"]["group"] = group
    assessment = _assess(_scan(tmp_path, local=local))
    assert assessment.axes.key_exchange is axis
    assert assessment.hndl_exposure is exposure
    assert f"{group} ({level})" in _facts(assessment)


def _replace_session(fields: dict[str, str]) -> dict[str, Any]:
    local = _local()
    session = local["transport"]
    for name in ("tls", "group", "cipher"):
        del session[name]
    session.update(fields)
    return local


@pytest.mark.parametrize(
    ("fields", "description", "action"),
    [
        ({"outcome": "plaintext"}, "without TLS", "authenticated TLS"),
        ({"outcome": "starttls_failed"}, "STARTTLS handshake failed", "TLS handshake error"),
        ({"outcome": "starttls_unavailable"}, "did not offer STARTTLS", "STARTTLS availability"),
        ({"outcome": "unknown"}, "transport encryption unknown", "TLS version"),
        ({"outcome": "encrypted", "group": "X25519MLKEM768"}, "exchange is unknown", "group"),
        ({"tls": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384"}, "exchange is unknown", "group"),
    ],
)
def test_session_without_negotiated_group(
    tmp_path: Path, fields: dict[str, str], description: str, action: str
) -> None:
    assessment = _assess(_scan(tmp_path, local=_replace_session(fields)))
    assert description in assessment.headline
    assert action in assessment.recommended_action
    assert assessment.axes.key_exchange is AxisStatus.UNKNOWN
    assert assessment.axes.pqc_support is PqcSupport.UNKNOWN
    assert "Negotiated group" not in _facts(assessment)
    _check_plaintext(assessment, recorded=fields.get("outcome") == "plaintext")


def _check_plaintext(assessment: ScanInterpretation, *, recorded: bool) -> None:
    if recorded:
        assert assessment.hndl_exposure is HndlExposure.AT_RISK
    else:
        assert "plaintext" not in assessment.model_dump_json().lower()
        assert assessment.hndl_exposure is HndlExposure.UNKNOWN


@pytest.mark.parametrize(
    ("fields", "reason", "action"),
    [
        ({"certificate_validation": "fail"}, "smtp_certificate_fail", "certificate"),
        ({"cipher": "DES-CBC3-SHA"}, "weak_classical_algorithm_observed", "cipher"),
    ],
)
def test_transport_issue_is_visible_despite_hybrid(
    tmp_path: Path, fields: dict[str, str], reason: str, action: str
) -> None:
    local = _local()
    local["transport"].update(fields)
    assessment = _assess(_scan(tmp_path, local=local))
    assert reason in assessment.reason_codes
    assert assessment.axes.protocol_hygiene is AxisStatus.ACTION_NEEDED
    assert assessment.hygiene_status is HygieneStatus.ACTION_NEEDED
    assert action in assessment.recommended_action


@pytest.mark.parametrize(("verified", "outcome"), [(True, "pass"), (False, "fail")])
def test_no_session_keeps_reported_dkim_status(
    tmp_path: Path, verified: bool, outcome: str
) -> None:
    local = _local()
    del local["transport"]
    local["dkim"]["verified"] = verified
    assessment = _assess(_scan(tmp_path, local=local))
    assert f"Saved DKIM result ({outcome})" in assessment.headline
    assert "SMTP transport is unknown" in assessment.headline
    assert assessment.hndl_exposure is HndlExposure.UNKNOWN
    assert assessment.axes.key_exchange is AxisStatus.UNKNOWN


def test_header_is_only_a_declaration_without_the_supplied_key() -> None:
    path = _FIXTURES / "delivery.eml"
    unchecked = _assess(import_email(None, path))
    checked = _assess(import_email(None, path, key_file=_FIXTURES / "delivery-key.txt"))
    assert "unchecked" in unchecked.headline
    assert "trusted DKIM key" in unchecked.recommended_action
    assert "Supplied-key DKIM result (pass)" in checked.headline
    assert "Supplied key check passed" in _facts(checked)
    assert checked.hndl_exposure is unchecked.hndl_exposure is HndlExposure.UNKNOWN


def test_publication_is_independent_of_receiver_action(tmp_path: Path) -> None:
    local = _local()
    local["policy"].update(
        observed_at=local["transport"]["utc"],
        authserv_id="mx.receiver.test",
        receiver_dmarc="fail",
        receiver_disposition="none",
        receiver_spf="pass",
        spf_domain=_DOMAIN,
        spf_identity="mailfrom",
    )
    assessment = _assess(_scan(tmp_path, local=local))
    facts = _facts(assessment)
    assert "Published DMARC p=reject" in facts
    assert "Receiver mx.receiver.test" in facts
    assert "DMARC fail, SPF pass and disposition none" in facts
    assert "Receiver SPF checked mailfrom for qureddy.test" in facts
    assert "DMARC" in assessment.recommended_action
    assert "receiver_dmarc_fail" in assessment.reason_codes


def test_policy_only_keeps_mx_and_dane_separate(tmp_path: Path) -> None:
    local = _local()
    route = {
        "observed_at": local["transport"]["utc"],
        "recipient_domain": _DOMAIN,
        "mx": "mx.qureddy.test",
        "sts_fetch": "validated",
        "sts_mode": "enforce",
        "sts_mx_match": False,
        "sts_max_age": 3600,
        "dnssec": "secure",
        "tlsa": "mismatch",
    }
    policy = {"run_id": local["run_id"], "author_domain": _DOMAIN, "route": route}
    assessment = _assess(_scan(tmp_path, local=policy))
    facts = _facts(assessment)
    assert "MTA-STS retrieval validated, mode enforce, MX match no" in facts
    assert "DNSSEC secure, TLSA mismatch" in facts
    assert {"sts_mx_mismatch", "tlsa_mismatch"} <= set(assessment.reason_codes)
    assert assessment.axes == _UNKNOWN_AXES
    assert "TLSA" in assessment.recommended_action


def test_indicators_never_establish_enforcement(tmp_path: Path) -> None:
    local = _local()
    local["route"] = {
        "observed_at": local["transport"]["utc"],
        "recipient_domain": "recipient.test",
        "mx": "mx.recipient.test",
        "sts_id": "1234",
        "dnssec": "secure",
    }
    local["transport"].update(
        starttls_advertised=True,
        requiretls_advertised=True,
        requiretls_phase="pre_tls",
        requiretls_requested=False,
    )
    assessment = _assess(_scan(tmp_path, local=local))
    facts = _facts(assessment)
    assert "MTA-STS retrieval unknown, mode unknown, MX match unknown" in facts
    assert "DNSSEC secure, TLSA unknown" in facts
    assert "REQUIRETLS advertised yes (pre_tls)" in facts
    assert "Message REQUIRETLS requested no" in facts
    assert assessment.axes.downgrade_resistance is AxisStatus.UNKNOWN


@pytest.mark.parametrize(
    ("report", "observation", "action"),
    [
        ({"daily": []}, "No measurements returned", "measurements"),
        ({"daily_error": 503}, "Provider HTTP 503", "unavailable"),
        ({"compliance_error": 403}, "Provider HTTP 403", "unavailable"),
        ({"parent_only": "qureddy.test"}, "only parent qureddy.test", "child domain"),
    ],
)
def test_provider_without_findings_keeps_scoped_assessment(
    tmp_path: Path, report: dict[str, object], observation: str, action: str
) -> None:
    scan = _scan(tmp_path, postmaster={"domain": "news.qureddy.test"} | report)
    assert not scan.findings
    assessment = _assess(scan)
    assert assessment.evidence_refs
    assert observation in _facts(assessment)
    assert "measured 0%" not in _facts(assessment)
    assert action in assessment.recommended_action
    assert assessment.axes == _UNKNOWN_AXES
    assert assessment.hygiene_status is HygieneStatus.UNKNOWN


def test_zero_and_missing_dates_are_distinct(tmp_path: Path) -> None:
    report = {
        "domain": _DOMAIN,
        "query": {
            "dates": ["2026-12-20", "2026-12-21"],
            "metrics": {"first": _INBOUND, "second": _OUTBOUND},
        },
        "daily": [
            _INBOUND | {"day": "2026-12-20", "rate": 0.0},
            _OUTBOUND | {"day": "2026-12-21", "rate": 0.000003},
        ],
    }
    assessment = _assess(_scan(tmp_path, postmaster=report))
    facts = _facts(assessment)
    assert '2026-12-20 TLS_ENCRYPTION_RATE traffic_direction="inbound" measured 0%.' in facts
    assert '2026-12-21 TLS_ENCRYPTION_RATE traffic_direction="outbound" measured 0.0003%.' in facts
    assert "2 requested measurements unavailable" in facts
    assert "postmaster_missing_rates" in assessment.reason_codes
    assert assessment.hndl_exposure is HndlExposure.UNKNOWN


def test_interrupted_rates_and_parent_coverage_can_coexist(tmp_path: Path) -> None:
    report = {
        "domain": "news.qureddy.test",
        "parent_only": _DOMAIN,
        "daily_error": 503,
        "partial": True,
        "daily": [_OUTBOUND | {"day": "2026-12-20", "rate": 1.0}],
    }
    assessment = _assess(_scan(tmp_path, postmaster=report))
    facts = _facts(assessment)
    assert "Daily rates coverage partial (Provider HTTP 503)" in facts
    assert "measured 100%" in facts
    assert "child compliance result" in facts
    assert assessment.axes.pqc_support is PqcSupport.UNKNOWN


def test_provider_never_supplies_delivery_claims(tmp_path: Path) -> None:
    report = {"domain": _DOMAIN, "compliance": {"ENCRYPTION": "COMPLIANT"}}
    provider = _assess(_scan(tmp_path, postmaster=report))
    assert "Requirement ENCRYPTION COMPLIANT" in _facts(provider)
    assert "cannot establish the TLS version" in _facts(provider)
    assert provider.axes == _UNKNOWN_AXES
    assert provider.hygiene_status is HygieneStatus.UNKNOWN


def test_provider_retains_separate_scope_in_mixed_receipt(tmp_path: Path) -> None:
    report = {"domain": _DOMAIN, "compliance": {"ENCRYPTION": "COMPLIANT"}}
    baseline = _assess(import_email(None, _RECEIPT))
    combined = _assess(_scan(tmp_path, local=_local(), postmaster=report))
    assert combined.axes == baseline.axes
    assert combined.hygiene_status == baseline.hygiene_status
    assert combined.recommended_action == baseline.recommended_action
    assert "Requirement ENCRYPTION COMPLIANT" in _facts(combined)
    assert "Classical DKIM" in _facts(combined)


def test_provider_requirement_can_trigger_review_without_a_delivery(tmp_path: Path) -> None:
    report = {"domain": _DOMAIN, "compliance": {"ENCRYPTION": "NEEDS_WORK"}}
    assessment = _assess(_scan(tmp_path, postmaster=report))
    assert "requirements flagged by Postmaster" in assessment.recommended_action
    assert assessment.axes == _UNKNOWN_AXES


@pytest.mark.parametrize(("dkim", "state"), [(None, "unexamined"), ([], "unsigned")])
def test_examination_state_is_not_inferred_from_coverage(
    tmp_path: Path, dkim: list[object] | None, state: str
) -> None:
    local = _local()
    local.update(author_domain=_DOMAIN, message_sha256=local["dkim"]["message_sha256"], dkim=dkim)
    without_coverage = _scan(tmp_path, local=local).model_copy(update={"coverage": ()})
    assert f"dkim_{state}" in assess_email_posture(without_coverage).reason_codes


def test_rate_preview_is_bounded_and_keeps_all_measurements(tmp_path: Path) -> None:
    rates = [_OUTBOUND | {"day": f"2026-12-{day:02d}", "rate": day / 10} for day in range(1, 10)]
    report = {"domain": _DOMAIN, "daily": rates[::-1]}
    result = _scan(tmp_path, postmaster=report)
    facts = _facts(_assess(result))
    assert "See Postmaster evidence for all 9 daily rates" in facts
    assert facts.count("measured ") == 8
    assert "2026-12-01" in facts
    assert "2026-12-09" in result.evidence[0].model_dump_json()
