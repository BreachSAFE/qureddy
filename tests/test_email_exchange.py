# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Sanitized Microsoft examples → attributed receiver claims, separate from verified DKIM.

Based on Microsoft Learn message-headers-eop-mdo and Exchange protocol-logging.
No real tenant data is needed to exercise these documented export shapes.
"""

from __future__ import annotations

import json
from io import BytesIO, StringIO
from pathlib import Path

import pytest

from qureddy.core.email_policy import DeliveryContext
from qureddy.output.rich4 import render_rich4
from qureddy.scanners.email.report import import_email


def _receiver() -> dict[str, object]:
    return {
        "kind": "microsoft365",
        "trusted": True,
        "run_id": "a" * 32,
        "author_domain": "sender.test",
        "message_sha256": "b" * 64,
        "authserv_id": "mail.receiver.test",
        "observed_at": "2026-07-01T12:00:00Z",
        "authentication_results": (
            "spf=pass (sender IP is 192.0.2.1) smtp.mailfrom=sender.test; "
            "dkim=pass (signature was verified) header.d=signer.test; "
            "dmarc=fail action=oreject header.from=sender.test; compauth=pass reason=103"
        ),
    }


def _receipt(tmp_path: Path, data: dict[str, object]) -> Path:
    path = tmp_path / "receiver.json"
    path.write_text(json.dumps({"exchange": data}), encoding="utf-8")
    return path


@pytest.mark.parametrize("kind", ["microsoft365", "exchange-online"])
def test_trusted_export_preserves_independent_claims(tmp_path: Path, kind: str) -> None:
    result = import_email(None, _receipt(tmp_path, {**_receiver(), "kind": kind}))
    assert result.target.host == "sender.test"
    assert not result.dkim_by_evidence()
    context = result.evidence[0].email
    assert isinstance(context, DeliveryContext)
    assert context.source == kind
    assert context.dkim_examination == "unexamined"
    assert context.policy
    assert context.policy.authserv_id == "mail.receiver.test"
    assert context.policy.receiver_dmarc == "fail"
    assert context.policy.receiver_compauth == "pass"
    assert context.policy.receiver_compauth_reason == "103"
    assert context.policy.receiver_action == "oreject"
    assert context.policy.receiver_disposition is None
    assert context.policy.receiver_spf == context.policy.receiver_dkim == "pass"
    assert context.policy.receiver_signer == "signer.test"
    assert "192.0.2.1" not in result.model_dump_json()
    stream = StringIO()
    render_rich4(result, stream)
    assert "Composite authentication" in stream.getvalue()
    assert "Receiver DKIM" in stream.getvalue()


@pytest.mark.parametrize(
    "text",
    [
        "dmarc=bestguesspass action=none header.from=sender.test",
        "mail.receiver.test; compauth=fail reason=001",
        "dkim=none",
    ],
)
def test_partial_receiver_results_stay_partial(tmp_path: Path, text: str) -> None:
    result = import_email(None, _receipt(tmp_path, {**_receiver(), "authentication_results": text}))
    context = result.evidence[0].email
    assert isinstance(context, DeliveryContext)
    assert context.policy
    policy = context.policy
    assert policy.receiver_spf is None
    assert policy.receiver_dmarc == ("bestguesspass" if "dmarc" in text else None)
    assert policy.receiver_compauth_reason == ("001" if "compauth" in text else None)
    assert policy.receiver_dkim == ("none" if "dkim" in text else None)


@pytest.mark.parametrize(
    "change",
    [
        {"trusted": False},
        {"trusted": 1},
        {"kind": "exchange-2003"},
        {"message_sha256": None},
        {"observed_at": "2026-07-01T12:00:00"},
        {"extra": "unrecognized"},
        {"authentication_results": "other.test; compauth=pass"},
        {"authentication_results": "dmarc=pass header.from=other.test"},
        {"authentication_results": "spf=pass smtp.mailfrom=user@sender.test"},
        {"authentication_results": "dkim=pass header.d=test; dkim=none"},
        {"authentication_results": "compauth=pass reason=1234"},
        {"authentication_results": "spf=pass smtp.mailfrom=test\r\nFrom: user@example.com"},
        {"authentication_results": "compauth=pass reason=103 reason=999"},
    ],
)
def test_reject_unbound_or_ambiguous_receiver_record(
    tmp_path: Path, change: dict[str, object]
) -> None:
    with pytest.raises(ValueError, match=r"Exchange|validation error"):
        import_email(None, _receipt(tmp_path, {**_receiver(), **change}))


def test_message_header_does_not_activate_exchange_adapter() -> None:
    message = (
        b"From: sender@sender.test\r\nAuthentication-Results: compauth=pass reason=103\r\n\r\n"
    )
    result = import_email(None, BytesIO(message))
    assert "compauth" not in result.model_dump_json()


def _log(kind: str = "Receive") -> dict[str, object]:
    fields = (
        "date-time,connector-id,session-id,sequence-number,local-endpoint,"
        "remote-endpoint,event,data,context"
    )
    event = ">" if kind == "Receive" else "<"
    header = (
        "#Software: Microsoft Exchange Server\n#Version: 15.2.0.0\n"
        f"#Log-type: SMTP {kind} Protocol Log\n#Fields: {fields}\n"
    )
    row = "2026-07-01T12:00:00.000Z,sanitized,AAA111,7,[2001:db8::1]:25,192.0.2.2:42123"
    return {
        "kind": "exchange-server",
        "trusted": True,
        "author_domain": "sender.test",
        "run_id": "c" * 32,
        "message_sha256": "d" * 64,
        "role": "relay",
        "receiver_host": "mx.receiver.test",
        "recipient_domain": "receiver.test",
        "protocol_log": header + row + f",{event},250-STARTTLS,\n",
    }


@pytest.mark.parametrize("kind", ["Send", "Receive"])
def test_exchange_connector_direction_and_offer_are_not_tls_proof(
    tmp_path: Path, kind: str
) -> None:
    result = import_email(None, _receipt(tmp_path, _log(kind)))
    context = result.evidence[0].email
    assert isinstance(context, DeliveryContext)
    assert context.transport
    assert context.route
    assert context.route.recipient_domain == "receiver.test"
    session = context.transport
    assert session.receiver_host == "mx.receiver.test"
    assert session.direction == kind.lower()
    assert session.receiver_port == (25 if kind == "Receive" else 42123)
    assert session.client_port == (42123 if kind == "Receive" else 25)
    assert session.starttls_advertised
    assert session.outcome == "unknown"
    assert session.tls is session.group is session.cipher is None
    assert "AAA111" not in result.model_dump_json()


def test_exchange_partial_tls_log_retains_version_without_guessing_suite(tmp_path: Path) -> None:
    data = _log()
    row = str(data["protocol_log"]).splitlines()[-1].partition(",>,")[0]
    data["protocol_log"] = (
        str(data["protocol_log"])
        + row.replace(",7,", ",8,")
        + ',*,,"TLS protocol SP_PROT_TLS1_2_SERVER negotiation succeeded using bulk encryption '
        + 'algorithm CALG_AES_128 with strength 128 bits, MAC hash algorithm CALG_SHA_256"\n'
    )
    result = import_email(None, _receipt(tmp_path, data))
    context = result.evidence[0].email
    assert isinstance(context, DeliveryContext)
    assert context.transport
    assert context.transport.tls == "TLSv1.2"
    assert context.transport.outcome == "encrypted"
    assert context.transport.cipher is context.transport.group is None
    assert result.evidence[0].evidence_type == "email.delivery"


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("15.2.0.0", "6.5.0.0"),
        ("192.0.2.2:42123", "192.0.2.2:65536"),
        ("date-time", "unsupported"),
        ("SMTP Receive", "POP"),
        ("250-STARTTLS", "MAIL FROM:<user@sender.test>"),
        ("AAA111", ""),
        ("00.000Z", "00.000"),
    ],
)
def test_reject_historical_or_unsanitized_protocol_logs(
    tmp_path: Path, before: str, after: str
) -> None:
    data = _log()
    data["protocol_log"] = str(data["protocol_log"]).replace(before, after)
    with pytest.raises(ValueError, match=r"Exchange|validation error"):
        import_email(None, _receipt(tmp_path, data))


@pytest.mark.parametrize(("before", "after"), [("AAA111", "BBB222"), (",7,", ",7,")])
def test_mixed_or_repeated_session_events_are_rejected(
    tmp_path: Path, before: str, after: str
) -> None:
    data = _log()
    text = str(data["protocol_log"])
    data["protocol_log"] = text + text.splitlines()[-1].replace(before, after)
    with pytest.raises(ValueError, match=r"Exchange|validation error"):
        import_email(None, _receipt(tmp_path, data))


@pytest.mark.parametrize("verdict", ["pass", "fail", "none"])
def test_receiver_evidence_is_distinct_from_local_verification(
    tmp_path: Path, verdict: str
) -> None:
    """A receiver's DKIM statement is evidence about authentication, never key strength."""
    record = _receiver()
    record["authentication_results"] = (
        f"dkim={verdict} header.d=sender.test; dmarc=bestguesspass action=none "
        "header.from=sender.test; compauth=pass reason=103"
    )
    result = import_email(None, _receipt(tmp_path, record))
    coverage = {item.scope: item for item in result.coverage}
    assert coverage["Receiver DKIM"].reason == verdict
    assert coverage["Receiver DKIM"].state.value == "complete"
    assert coverage["Local DKIM"].state.value == "not_run"
    assert coverage["Composite authentication"].reason == "pass"
    posture = result.summary.interpretation
    assert posture
    assert f"Receiver DKIM {verdict}" in posture.headline
    assert "Local DKIM" in posture.headline
    facts = " ".join(posture.display.evaluation.observed_facts)
    assert "signer sender.test" in facts
    assert "Composite authentication pass" in facts
    assert "reason 103" in facts
    assert "Reported action none." in facts
    assert "No DKIM examination supplied" not in facts
    assert f"receiver_dkim_{verdict}" in posture.reason_codes
    assert f"dkim_{verdict}" not in posture.reason_codes
    assert "receiver_compauth_pass" in posture.reason_codes
    assert result.summary.quscore
    assert result.summary.quscore.scope == "provider"
    assert result.summary.quscore.score == (400 if verdict == "pass" else 300)
    assert result.summary.quscore.signature_points is None
    if verdict == "fail":
        assert "receiver" in posture.recommended_action
        assert "DKIM" in posture.recommended_action
