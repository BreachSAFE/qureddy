# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Inbox → bounded original message + DNS → existing message and policy evidence."""

from __future__ import annotations

import json
from contextlib import nullcontext
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import dns.message
import pytest
from typer.testing import CliRunner

from qureddy.cli import app
from qureddy.core.dns import DNSRecord

_LAB = Path(__file__).parent / "fixtures/email"
_ORIGIN = "http://127.0.0.1:8025"
_CLI = ["scan", "email", "qureddy.test", "--format", "json"]
_MAILHOG = "qureddy.scanners.email.mailhog.collect_mailhog"
_OWNER = "delivery._domainkey.qureddy.test"


def _txt(owner: str, *values: str, error: bool = False) -> DNSRecord:
    return DNSRecord(
        name=owner,
        source="system-resolver",
        rrtype="TXT",
        observed_at=datetime.now(UTC),
        values=values,
        status="error" if error else ("answer" if values else "nodata"),
    )


def _key(name: str) -> str:
    answer = dns.message.from_text((_LAB / name).read_text()).answer[0][0]
    return b"".join(answer.strings).decode("ascii")


def _setup(monkeypatch: pytest.MonkeyPatch, raw: bytes, key: DNSRecord) -> list[str]:
    requests: list[str] = []

    def resolve(name: str) -> DNSRecord:
        requests.append(name)
        if name == key.name:
            return key
        if name == "qureddy.test":
            return _txt(name, "v=spf1 -all")
        return _txt(name)

    monkeypatch.delenv("QUREDDY_EMAIL_DIR", raising=False)
    monkeypatch.delenv("QUREDDY_EMAIL_INBOX", raising=False)
    monkeypatch.setattr(
        "qureddy.scanners.email.inbox.live_resolver", lambda _host: nullcontext(None)
    )
    monkeypatch.setattr(_MAILHOG, lambda endpoint, domain: raw)
    monkeypatch.setattr("qureddy.scanners.email.publisher.mail_routes", lambda _host, _local: ())
    monkeypatch.setattr("qureddy.scanners.email.publisher.resolve_txt", resolve)
    monkeypatch.setattr("qureddy.scanners.email.signing_dns.resolve_txt", resolve)
    return requests


def _report(*args: str) -> dict[str, Any]:
    run = CliRunner().invoke(app, [*_CLI, *args])
    assert run.exit_code == 0, run.output
    assert "sender@" not in run.stdout
    assert "X-QuReddy" not in run.stdout
    result = json.loads(run.stdout)
    assert isinstance(result, dict)
    return result


@pytest.mark.parametrize("changed", [False, True])
def test_live_inbox_verification_and_domain_policy(
    monkeypatch: pytest.MonkeyPatch, *, changed: bool
) -> None:
    data = (_LAB / "delivery.eml").read_bytes() + (b"Changed.\r\n" if changed else b"")
    txt = _key("delivery-key.txt")
    requests = _setup(monkeypatch, data, _txt(_OWNER, txt))
    result = _report("--inbox", _ORIGIN)
    assert requests.count(_OWNER) == 1
    assert {
        "qureddy.test",
        "_dmarc.qureddy.test",
        "default._bimi.qureddy.test",
        "_smtp._tls.qureddy.test",
        "_mta-sts.qureddy.test",
    } <= set(requests)
    assert txt not in json.dumps(result)
    _assert_message_score(result, changed=changed)


def _assert_message_score(result: dict[str, Any], *, changed: bool) -> None:
    q = result["summary"]["quscore"]
    assert q["scope"] == "message"
    assert q["transport"] == "unreported"
    assert q["dkim"] == (["fail"] if changed else ["pass"])
    assert q["score"] == (300 if changed else 606)
    sig = next(row for row in result["evidence"] if row["evidence_type"] == "email.dkim.signature")
    assert "DNS" in sig["source"]
    assert sig["email"]["verifier"] == "dkimpy-dns"
    assert any(row["rule_id"] == "email.spf" for row in result["findings"])


@pytest.mark.parametrize("status", ["no_key", "revoked", "temporary_error"])
def test_dns_failure_keeps_message(monkeypatch: pytest.MonkeyPatch, status: str) -> None:
    value = ("v=DKIM1; p=",) if status == "revoked" else ()
    record = _txt(_OWNER, *value, error=status == "temporary_error")
    _setup(monkeypatch, (_LAB / "delivery.eml").read_bytes(), record)
    monkeypatch.setenv("QUREDDY_EMAIL_INBOX", _ORIGIN)
    result = _report()
    sig = next(
        row["email"] for row in result["evidence"] if row["evidence_type"] == "email.dkim.signature"
    )
    assert sig["reason"] == status
    assert sig["verified"] is (None if status == "temporary_error" else False)
    q = result["summary"]["quscore"]
    assert q["score"] == (361 if status == "temporary_error" else 300)
    assert q["scope"] == "message"
    assert q["dkim_points"] in (None, 0)


def test_inbox_mismatch_before_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    data = (
        (_LAB / "delivery.eml").read_bytes().replace(b"sender@qureddy.test", b"sender@other.test")
    )
    requests = _setup(monkeypatch, data, _txt(_OWNER))
    run = CliRunner().invoke(app, [*_CLI, "--inbox", _ORIGIN])
    assert run.exit_code != 0
    assert not run.stdout
    assert requests == []


def test_inbox_does_not_override_explicit_stream(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("QUREDDY_EMAIL_INBOX", _ORIGIN)
    monkeypatch.setattr(_MAILHOG, lambda *_: pytest.fail("unexpected inbox access"))
    run = CliRunner().invoke(app, _CLI, input=(_LAB / "delivery.eml").read_bytes())
    assert run.exit_code == 0
    assert json.loads(run.stdout)["summary"]["quscore"]["dkim"] == ["unchecked"]


@pytest.mark.parametrize("other", [["--offline"], ["--dkim-key", "key.txt"], ["--evidence", "-"]])
def test_conflicting_inputs_never_access_inbox(
    monkeypatch: pytest.MonkeyPatch, other: list[str]
) -> None:
    monkeypatch.setattr(_MAILHOG, lambda *_: pytest.fail("unexpected inbox access"))
    run = CliRunner().invoke(app, [*_CLI, "--inbox", _ORIGIN, *other])
    assert run.exit_code == 4
    assert not run.stdout


def test_unavailable_inbox_keeps_output(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def unavailable(*_: object) -> bytes:
        raise OSError("private@invalid.test")

    monkeypatch.setattr(_MAILHOG, unavailable)
    path = tmp_path / "out.json"
    path.write_text("keep")
    run = CliRunner().invoke(app, [*_CLI, "--inbox", _ORIGIN, "-o", str(path), "--vvv"])
    assert run.exit_code == 2
    assert "private" not in run.output
    assert path.read_text() == "keep"


def test_explicit_imaps_uses_only_verified_collector(monkeypatch: pytest.MonkeyPatch) -> None:
    data = (_LAB / "delivery.eml").read_bytes()
    record = _txt(_OWNER, _key("delivery-key.txt"))
    _setup(monkeypatch, data, record)
    endpoint = "imaps://inbox.example.org:993"
    login = "audit@inbox.example.org"
    monkeypatch.setenv("QUREDDY_EMAIL_USER", login)
    monkeypatch.setenv("QUREDDY_EMAIL_DIR", "missing")
    monkeypatch.setattr(_MAILHOG, lambda *_: pytest.fail("unexpected MailHog access"))

    def collect(url: str, author: str, user: str, password: object) -> bytes:
        assert (url, author, user) == (endpoint, "qureddy.test", login)
        assert callable(password)
        return data

    monkeypatch.setattr("qureddy.scanners.email.imap_inbox.collect_imaps", collect)
    result = _report("--inbox", endpoint, "--vvv")
    assert login not in json.dumps(result)
    assert endpoint not in json.dumps(result)
    _assert_message_score(result, changed=False)


def test_unsigned_inbox_with_unavailable_policy(monkeypatch: pytest.MonkeyPatch) -> None:
    data = b"From: operations@qureddy.test\r\nSubject: test\r\n\r\nOriginal"
    requests = _setup(monkeypatch, data, _txt(_OWNER))
    monkeypatch.setattr(
        "qureddy.scanners.email.publisher.resolve_txt", lambda name: _txt(name, error=True)
    )
    result = _report("--inbox", _ORIGIN)
    assert requests == []
    assert result["summary"]["quscore"]["dkim"] == ["unsigned"]
    assert any(row["state"] == "failed" for row in result["coverage"])


def test_offline_skips_configured_inbox(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("QUREDDY_EMAIL_INBOX", _ORIGIN)
    monkeypatch.setattr(_MAILHOG, lambda *_: pytest.fail("unexpected inbox access"))
    run = CliRunner().invoke(app, [*_CLI, "--offline"])
    assert run.exit_code == 4
    assert not run.stdout


def test_noninteractive_inbox_never_reads_password(monkeypatch: pytest.MonkeyPatch) -> None:
    def collect(_url: str, _domain: str, _user: str, password: Any) -> bytes:
        password()
        pytest.fail("missing terminal should stop input")

    monkeypatch.setattr("qureddy.scanners.email.imap_inbox.collect_imaps", collect)
    run = CliRunner().invoke(app, [*_CLI, "--inbox", "imaps://inbox.example.org"])
    assert run.exit_code == 4
    assert "terminal" in run.stderr
    assert not run.stdout
