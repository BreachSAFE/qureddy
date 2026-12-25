# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Public mail policy through the CLI. All DNS replies are local test data."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import dns.resolver
import dns.rrset
import pytest
from typer.testing import CliRunner

from qureddy.cli import app
from qureddy.scanners.common.dns_txt import resolve_txt

_DOMAIN = "example.org"
_ANSWERS = {
    _DOMAIN: ['"v=spf1 " "-all"', '"private-verification-token"'],
    "_dmarc.example.org": ['"v=DMARC1; p=reject; sp=quarantine; psd=n"'],
    "_mta-sts.example.org": ['"v=STSv1; id=one"'],
    "default._bimi.example.org": ['"v=BIMI1; l=; a=;"'],
    "_smtp._tls.example.org": ['"v=TLSRPTv1; rua=mailto:private@example.org"'],
}


@pytest.fixture
def published(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    monkeypatch.delenv("QUREDDY_EMAIL_DIR", raising=False)
    lookups: list[str] = []

    def answer(owner: str, kind: str, *, lifetime: float, search: bool) -> object:
        assert kind == "TXT"
        assert owner.endswith(".")
        assert not search
        assert 0 < lifetime <= 2
        name = owner[:-1]
        lookups.append(name)
        if name not in _ANSWERS:
            raise dns.resolver.NoAnswer
        rrset = dns.rrset.from_text(owner, 60, "IN", kind, *_ANSWERS[name])
        return type("Answer", (), {"rrset": rrset})()

    monkeypatch.setattr(dns.resolver, "resolve", answer)
    return lookups


@pytest.mark.parametrize("route", [["scan"], ["scan", "email"], ["--email"]])
def test_domain_to_policy_without_files(route: list[str], published: list[str]) -> None:
    run = CliRunner().invoke(app, [*route, "Example.ORG.", "--format", "json"])
    assert run.exit_code == 0, run.output
    payload = json.loads(run.stdout)
    assert set(published) == set(_ANSWERS)
    assert len(published) == 5
    assert payload["target"]["host"] == _DOMAIN
    assert "private" not in run.stdout
    assert "fallback -all" in run.stdout
    assert "p=reject" in run.stdout


def test_dns_provenance_and_score(published: list[str]) -> None:
    result = CliRunner().invoke(app, ["scan", _DOMAIN, "--format", "json"])
    payload = json.loads(result.stdout)
    assert len(published) == 5
    assert payload["summary"]["quscore"]["scope"] == "policy"
    assert payload["summary"]["quscore"]["score"] == 625
    assert payload["scan"]["total_attempts"] == 5
    assert all(item["dns"]["ttl"] == 60 for item in payload["evidence"])
    assert any(row["collector"] == "DNS" for row in payload["coverage"])


def test_exact_host_can_inherit_only_dmarc(published: list[str]) -> None:
    run = CliRunner().invoke(app, ["scan", "smtp.example.org"])
    assert run.exit_code == 0, run.output
    text = " ".join(run.stdout.split())
    assert "email://smtp.example.org" in text
    assert "QuScore" in text
    assert "sp=quarantine" in text
    assert "_dmarc.example.org" in published
    assert "example.org" not in published
    assert "_dmarc.org" not in published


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
def test_no_lookup_for_non_domain_inputs(args: list[str], published: list[str]) -> None:
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 4
    assert not published


def test_piped_message_never_triggers_dns(published: list[str]) -> None:
    eml = b"From: sender@example.org\r\nSubject: From local storage\r\n\r\nTest\r\n"
    run = CliRunner().invoke(app, ["scan", "example.org"], input=eml)
    assert run.exit_code == 0, run.output
    assert "Unsigned message" in run.stdout
    assert not published


def test_direct_message_path(published: list[str]) -> None:
    source = Path(__file__).parent / "fixtures/email/delivery.eml"
    run = CliRunner().invoke(app, ["scan", str(source), "--offline"])
    assert run.exit_code == 0, run.output
    assert "qureddy.test" in run.stdout
    assert not published


def test_resolver_failure_cannot_claim_absence(published: list[str]) -> None:
    with patch.object(dns.resolver, "resolve", side_effect=dns.resolver.LifetimeTimeout):
        run = CliRunner().invoke(app, ["scan", _DOMAIN, "--format", "json"])
    assert run.exit_code == 2, run.output
    report = json.loads(run.stdout)
    assert all(row["dns"]["status"] == "error" for row in report["evidence"])
    assert all("missing" not in row["finding_type"] for row in report["findings"])
    assert any(item["state"] == "failed" for item in report["coverage"])


def test_partial_dns_results_do_not_fabricate_absence(published: list[str]) -> None:
    real = dns.resolver.resolve

    def one_error(name: str, *args: object, **kwargs: object) -> object:
        if name == "_dmarc.example.org.":
            raise dns.resolver.NoNameservers
        return real(name, *args, **kwargs)

    with patch.object(dns.resolver, "resolve", side_effect=one_error):
        run = CliRunner().invoke(app, ["scan", "example.org", "--format", "json"])
    assert run.exit_code == 0, run.output
    report = json.loads(run.stdout)
    assert any(item["state"] == "partial" for item in report["coverage"])
    assert any(f["finding_type"] == "email.dmarc.unassessed" for f in report["findings"])
    assert "fallback -all" in run.stdout
    assert "_dmarc.org" not in published


def test_dmarc_maximum_questions_and_no_mailbox_disclosure(published: list[str]) -> None:
    mailbox = "private@a.b.c.d.e.f.g.h.i.some.org"
    run = CliRunner().invoke(app, ["scan", "email", mailbox, "--format", "json"])
    assert run.exit_code == 0
    owners = [name for name in published if name.startswith("_dmarc.")]
    assert len(owners) == 8
    assert owners[1] == "_dmarc.e.f.g.h.i.some.org"
    assert "private" not in run.output
    assert not any("private" in name for name in published)


def test_offline_domain_cannot_touch_resolver_or_previous_report(
    tmp_path: Path, published: list[str]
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


def test_optional_branding_cannot_mask_an_outage(published: list[str]) -> None:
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
