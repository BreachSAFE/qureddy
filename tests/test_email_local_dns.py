# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""A test DNS zone is explicit, limited to its own labels and shared by DKIM and policy."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import TYPE_CHECKING

import dns.resolver
import dns.rrset
import pytest
from typer.testing import CliRunner

from qureddy.cli import app
from qureddy.scanners.common.dns_txt import resolve_txt

if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture
def test_zones(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.delenv("QUREDDY_EMAIL_DIR", raising=False)
    monkeypatch.delenv("QUREDDY_EMAIL_INBOX", raising=False)
    path = tmp_path / "qureddy" / "test-dns.json"
    path.parent.mkdir()
    path.write_text(json.dumps({"lab.test": 15454, "example.org": 15000}))
    return path


def _answer(name: str, kind: str, **_options: object) -> SimpleNamespace:
    if kind != "TXT":
        raise dns.resolver.NoAnswer
    values = {
        "_mta-sts": "v=STSv1; id=abc1",
        "_dmarc": "v=DMARC1; p=reject",
        "_smtp": "v=TLSRPTv1; rua=mailto:tls@lab.test",
    }
    text = values.get(name.split(".", maxsplit=1)[0], "v=spf1 -all")
    return SimpleNamespace(rrset=dns.rrset.from_text(name, 60, "IN", kind, f'"{text}"'))


@pytest.mark.usefixtures("test_zones")
def test_policy_and_key_use_the_same_explicit_test_zone(monkeypatch: pytest.MonkeyPatch) -> None:
    owners: list[str] = []

    def lookup(
        resolver: dns.resolver.Resolver, name: str, kind: str, **opts: object
    ) -> SimpleNamespace:
        assert list(resolver.nameservers) == ["127.0.0.1"]
        assert resolver.port == 15454
        owners.append(name)
        return _answer(name, kind, **opts)

    monkeypatch.setattr(dns.resolver, "resolve", lambda *_a, **_k: pytest.fail("unexpected DNS"))
    monkeypatch.setattr(dns.resolver.Resolver, "resolve", lookup)
    run = CliRunner().invoke(app, ["scan", "email", "lab.test", "--format", "rich", "-vvv"])
    assert run.exit_code == 0, run.output
    assert set(owners) == {
        "lab.test.",
        "_dmarc.lab.test.",
        "_25._tcp.lab.test.",
        "_mta-sts.lab.test.",
        "default._bimi.lab.test.",
        "_smtp._tls.lab.test.",
    }
    assert "loopback-resolver" in run.stdout
    assert "DMARC policy" in run.stdout
    assert "SPF sender policy" in run.stdout
    assert "MTA-STS indicator present" in run.stdout
    assert "SMTP TLS reporting" in run.stdout
    assert resolve_txt("mail._domainkey.lab.test").source == "loopback-resolver"


@pytest.mark.usefixtures("test_zones")
@pytest.mark.parametrize(
    "name", ["example.org", "other.test", "notlab.test", "lab.test.example.org"]
)
def test_unrelated_names_stay_on_the_system_resolver(
    name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(dns.resolver, "resolve", _answer)
    result = resolve_txt(name)
    assert result.source == "system-resolver"
    assert result.status == "answer"


@pytest.mark.parametrize("value", ["false", "0", "65536", "null", '"localhost"', "{"])
def test_invalid_lab_config_never_reroutes_or_reports_missing(
    value: str, test_zones: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    test_zones.write_text('{"lab.test":' + value + "}")
    monkeypatch.setattr(dns.resolver, "resolve", lambda *_a, **_k: pytest.fail("unexpected DNS"))
    assert resolve_txt("lab.test").status == "error"


def test_lab_dns_timeout_is_not_absence(test_zones: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def timeout(*_a: object, **_k: object) -> None:
        raise dns.resolver.LifetimeTimeout

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", timeout)
    monkeypatch.setattr(dns.resolver, "resolve", lambda *_a, **_k: pytest.fail("unexpected DNS"))
    result = resolve_txt("lab.test")
    assert result.source == "loopback-resolver"
    assert result.status == "error"
