# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Mail domain → controlled DNS replies → policy and route evidence, without HTTPS."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import dns.exception
import dns.resolver
import dns.rrset
import pytest
from typer.testing import CliRunner

from qureddy.cli import app
from qureddy.scanners.common.dns_txt import resolve_txt

type _Questions = list[tuple[str, str]]
type _Reply = tuple[str, ...] | type[dns.exception.DNSException]

_DOMAIN = "example.org"
_ANSWERS: dict[tuple[str, str], _Reply] = {
    (_DOMAIN, "TXT"): ('"v=spf1 " "-all"', '"private-verification-token"'),
    ("_dmarc.example.org", "TXT"): ('"v=DMARC1; p=reject; sp=quarantine; psd=n"',),
    ("_mta-sts.example.org", "TXT"): ('"v=STSv1; id=one"',),
    ("default._bimi.example.org", "TXT"): ('"v=BIMI1; l=; a=;"',),
    ("_smtp._tls.example.org", "TXT"): ('"v=TLSRPTv1; rua=mailto:private@example.org"',),
    (_DOMAIN, "MX"): (),
    ("_25._tcp.example.org", "TLSA"): (),
}


@pytest.fixture
def published(monkeypatch: pytest.MonkeyPatch) -> _Questions:
    # Keep every question on the patched resolver even when Unbound is installed.
    monkeypatch.setenv("QUREDDY_DNS_MODE", "system")
    monkeypatch.delenv("QUREDDY_EMAIL_DIR", raising=False)
    monkeypatch.delenv("QUREDDY_EMAIL_INBOX", raising=False)
    # Exercise the DNS indicator without downloading a policy or counting an HTTPS attempt.
    monkeypatch.setattr("qureddy.scanners.email.report.collect_sts", lambda _host, _dns: None)
    lookups: _Questions = []

    def answer(owner: str, kind: str, *, lifetime: float, search: bool) -> object:
        assert kind in {"TXT", "MX", "TLSA"}
        assert owner.endswith(".")
        assert not search
        assert 0 < lifetime <= 2
        question = owner[:-1], kind
        lookups.append(question)
        reply = _ANSWERS.get(question, ())
        if isinstance(reply, type):
            raise reply
        if not reply:
            raise dns.resolver.NoAnswer
        rrset = dns.rrset.from_text(owner, 60, "IN", kind, *reply)
        return type("Answer", (), {"rrset": rrset})()

    monkeypatch.setattr(dns.resolver, "resolve", answer)
    return lookups


@pytest.mark.parametrize("route", [["scan"], ["scan", "email"], ["--email"]])
def test_domain_to_policy_without_files(route: list[str], published: _Questions) -> None:
    run = CliRunner().invoke(app, [*route, "Example.ORG.", "--format", "json"])
    assert run.exit_code == 0, run.output
    payload = json.loads(run.stdout)
    assert set(published) == set(_ANSWERS)
    assert len(published) == len(_ANSWERS)
    assert payload["target"]["host"] == _DOMAIN
    assert "private" not in run.stdout
    assert "fallback -all" in run.stdout
    assert "p=reject" in run.stdout


def test_dns_provenance_and_score(published: _Questions) -> None:
    result = CliRunner().invoke(app, ["scan", _DOMAIN, "--format", "json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert len(published) == len(_ANSWERS)
    assert payload["summary"]["quscore"]["scope"] == "policy"
    assert payload["summary"]["quscore"]["score"] == 625
    assert payload["scan"]["total_attempts"] == len(published)
    rows = [item["dns"] for item in payload["evidence"]]
    assert {(row["name"], row["rrtype"]) for row in rows} == set(_ANSWERS)
    assert all(row["source"] == "system-resolver" for row in rows)
    assert all(row["ttl"] == 60 for row in rows if row["rrtype"] == "TXT")
    assert all(row["status"] == "nodata" for row in rows if row["rrtype"] != "TXT")
    assert any(f["finding_type"] == "email.dane.unassessed" for f in payload["findings"])
    assert any(row["collector"] == "DNS" for row in payload["coverage"])


def test_exact_host_can_inherit_only_dmarc(published: _Questions) -> None:
    run = CliRunner().invoke(app, ["scan", "smtp.example.org"])
    assert run.exit_code == 0, run.output
    text = " ".join(run.stdout.split())
    assert "email://smtp.example.org" in text
    assert "QuScore" in text
    assert "sp=quarantine" in text
    assert ("_dmarc.example.org", "TXT") in published
    assert all(name != _DOMAIN for name, _ in published)
    assert ("_dmarc.org", "TXT") not in published


@pytest.mark.parametrize(
    "args",
    [
        ["scan", "email", "example.org", "--offline"],
        ["scan", "email", "example.org", "--dkim-key", "no-key.txt"],
        ["scan", "email", "example.org", "-"],
        ["scan", "email", "127.0.0.1"],
        ["scan", "email", "some.eml"],
        ["scan", "email", "localhost"],
    ],
)
def test_no_lookup_for_non_domain_inputs(args: list[str], published: _Questions) -> None:
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 4
    assert not published


def test_piped_message_never_triggers_dns(published: _Questions) -> None:
    eml = b"From: sender@example.org\r\nSubject: From local storage\r\n\r\nTest\r\n"
    run = CliRunner().invoke(app, ["scan", "example.org"], input=eml)
    assert run.exit_code == 0, run.output
    assert "Unsigned message" in run.stdout
    assert not published


def test_direct_message_path(published: _Questions) -> None:
    source = Path(__file__).parent / "fixtures/email/delivery.eml"
    run = CliRunner().invoke(app, ["scan", str(source), "--offline"])
    assert run.exit_code == 0, run.output
    assert "qureddy.test" in run.stdout
    assert not published


def test_resolver_failure_cannot_claim_absence(published: _Questions, tmp_path: Path) -> None:
    """Commit the failed scan before returning the target error to the caller."""
    output = tmp_path / "report.json"
    with patch.object(dns.resolver, "resolve", side_effect=dns.resolver.LifetimeTimeout):
        run = CliRunner().invoke(app, ["scan", _DOMAIN, "--format", "json", "-o", str(output)])
    assert run.exit_code == 2, run.output
    assert not run.stdout
    report = json.loads(output.read_bytes())
    assert all(row["dns"]["status"] == "error" for row in report["evidence"])
    assert all("missing" not in row["finding_type"] for row in report["findings"])
    assert any(item["state"] == "failed" for item in report["coverage"])


def test_partial_dns_results_do_not_fabricate_absence(
    monkeypatch: pytest.MonkeyPatch, published: _Questions
) -> None:
    monkeypatch.setitem(_ANSWERS, ("_dmarc.example.org", "TXT"), dns.resolver.NoNameservers)
    run = CliRunner().invoke(app, ["scan", "example.org", "--format", "json"])
    assert run.exit_code == 0, run.output
    report = json.loads(run.stdout)
    assert any(item["state"] == "partial" for item in report["coverage"])
    assert any(f["finding_type"] == "email.dmarc.unassessed" for f in report["findings"])
    assert "fallback -all" in run.stdout
    assert ("_dmarc.org", "TXT") not in published


def test_dmarc_maximum_questions_and_no_mailbox_disclosure(published: _Questions) -> None:
    mailbox = "private@a.b.c.d.e.f.g.h.i.some.org"
    run = CliRunner().invoke(app, ["scan", "email", mailbox, "--format", "json"])
    assert run.exit_code == 0
    owners = [name for name, kind in published if kind == "TXT" and name.startswith("_dmarc.")]
    assert len(owners) == 8
    assert owners[1] == "_dmarc.e.f.g.h.i.some.org"
    assert "private" not in run.output
    assert not any("private" in name for name, _ in published)


def test_offline_domain_cannot_touch_resolver_or_previous_report(
    tmp_path: Path, published: _Questions
) -> None:
    output = tmp_path / "report"
    output.write_bytes(b"prior")
    run = CliRunner().invoke(app, ["scan", _DOMAIN, "--offline", "-o", str(output)])
    assert run.exit_code == 4
    assert output.read_bytes() == b"prior"
    assert not published


@pytest.mark.parametrize(
    ("failure", "expected"),
    [
        (dns.resolver.NXDOMAIN, "nxdomain"),
        (dns.resolver.NoAnswer, "nodata"),
        (dns.resolver.NoNameservers, "error"),
        (OSError, "error"),
    ],
)
def test_dns_answer_states(failure: type[Exception], expected: str) -> None:
    with patch.object(dns.resolver, "resolve", side_effect=failure):
        record = resolve_txt(_DOMAIN)
    assert record.status == expected
    assert record.dnssec == "indeterminate"
    assert not record.values


def test_dns_malformed_response_is_never_absence() -> None:
    with patch.object(dns.resolver, "resolve") as lookup:
        lookup.return_value.rrset = dns.rrset.from_text("example.org.", 30, "IN", "A", "192.0.2.2")
        assert resolve_txt(_DOMAIN).status == "error"


def test_empty_response_is_not_an_omitted_measurement() -> None:
    with patch.object(dns.resolver, "resolve") as lookup:
        lookup.return_value.rrset = None
        assert resolve_txt(_DOMAIN).status == "nodata"


def test_optional_branding_cannot_mask_an_outage(published: _Questions) -> None:
    def unavailable(name: str, *_args: object, **_kwargs: object) -> object:
        if name == "default._bimi.example.org.":
            raise dns.resolver.NoAnswer
        raise dns.resolver.NoNameservers

    with patch.object(dns.resolver, "resolve", side_effect=unavailable):
        run = CliRunner().invoke(app, ["scan", _DOMAIN, "--format", "json"])
    assert run.exit_code == 2
    report = json.loads(run.stdout)
    assert report["summary"]["quscore"]["score"] is None
    assert any(f["finding_type"] == "email.bimi.not_published" for f in report["findings"])
