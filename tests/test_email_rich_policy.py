# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Domain profile or explicit receipt → scoped DNS facts and visible policy conclusions."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from rich.cells import cell_len
from typer.testing import CliRunner

from qureddy.cli import app
from qureddy.scanners.email.report import import_email

_DELIVERY = Path(__file__).parent / "fixtures/email/delivery.json"


def _snapshot(tmp_path: Path, *, mixed: bool = False) -> Path:
    """Use the lab's published SPF policy and add private reporting URI sentinels."""
    local = json.loads(_DELIVERY.read_bytes())["local"]
    common = {
        "rrtype": "TXT",
        "observed_at": local["transport"]["utc"],
        "source": "lab",
        "dnssec": "secure",
    }
    rows = [
        ("qureddy.test", local["policy"]["spf"]),
        ("_dmarc.qureddy.test", "v=DMARC1; p=reject; rua=mailto:private@qureddy.test"),
        ("_smtp._tls.qureddy.test", "v=TLSRPTv1; rua=https://reports.test/hidden?tag=private"),
        ("_mta-sts.qureddy.test", "v=STSv1; id=saved"),
    ]
    data = {
        "domain": "qureddy.test",
        "dns": [{**common, "name": name, "values": [value]} for name, value in rows],
        "sts_policy": "version: STSv1\nmode: testing\nmx: *.qureddy.test\nmax_age: 604800\n",
    }
    if mixed:
        data["local"] = local
    path = tmp_path / "qureddy.test.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


@pytest.mark.parametrize("route", ["profile", "file", "alias"])
def test_policy_details_visible_without_dns_as_cryptography(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, route: str
) -> None:
    path = _snapshot(tmp_path)
    monkeypatch.setenv("QUREDDY_EMAIL_DIR", str(tmp_path))
    args = ["--email"] if route == "alias" else ["scan", "email"]
    args += [str(path), "--offline"] if route == "file" else ["qureddy.test"]
    report = CliRunner().invoke(app, args)
    assert report.exit_code == 0, report.stderr
    text = " ".join(report.stdout.split())
    assert "DNS observations" in text
    assert "_dmarc.qureddy.test" in text
    assert "Observed cryptography" not in text
    assert "SMTP TLS points" not in text
    assert "qr-ev-" not in text
    assert "private" not in text
    assert "hidden" not in text
    assert max(map(cell_len, report.stdout.splitlines())) <= 80
    for finding in import_email(None, path).findings:
        assert finding.title in text
        assert finding.description in text


def test_profile_with_delivery_preserves_cryptographic_inventory(tmp_path: Path) -> None:
    path = _snapshot(tmp_path, mixed=True)
    report = CliRunner().invoke(app, ["scan", "email", str(path), "--format", "rich"])
    assert report.exit_code == 0, report.stderr
    text = " ".join(report.stdout.split())
    assert "Published p=reject" in text
    assert "DNS observations" in text
    crypto = text.partition("Observed cryptography")[2].partition("Findings (")[0]
    assert "TLSv1.3" in crypto
    assert "rsa-sha256" in crypto
    assert "dns-txt" not in crypto
    assert "email-mta-sts" not in crypto


@pytest.mark.parametrize("options", [[], ["-vvv"]])
def test_filtered_policy_does_not_reappear_in_an_observation_table(
    tmp_path: Path, options: list[str]
) -> None:
    path = _snapshot(tmp_path)
    report = CliRunner().invoke(
        app, ["scan", "email", str(path), "--min-severity", "high", *options]
    )
    assert report.exit_code == 0, report.stderr
    assert "Findings (showing 0 of" in report.stdout
    assert "DNS observations" in report.stdout
    assert "Published p=reject" not in report.stdout


@pytest.mark.parametrize("options", [[], ["-vvv"]])
@pytest.mark.parametrize("kind", ["arc", "smime", "openpgp"])
def test_message_findings_keep_their_verification_limit_once(
    tmp_path: Path, options: list[str], kind: str
) -> None:
    """Do not convert an unverified declaration or unchecked chain into a result."""
    path = _DELIVERY.with_name("arc.eml")
    if kind != "arc":
        path = tmp_path / "message.eml"
        media = {
            "smime": "application/pkcs7-mime; smime-type=enveloped-data",
            "openpgp": 'multipart/encrypted; protocol="application/pgp-encrypted"; boundary=abc',
        }[kind]
        raw = f"From: sender@qureddy.test\r\nContent-Type: {media}\r\n\r\n"
        path.write_bytes(raw.encode())
    args = ["scan", "email", str(path), "--offline", *options]
    report = CliRunner().invoke(app, args)
    assert report.exit_code == 0, report.stderr
    text = " ".join(report.stdout.split())
    source = import_email(None, path)
    (control,) = [f for f in source.findings if f.rule_id in {"email.arc", "email.mime"}]
    assert text.count(control.title) == 1
    assert text.count(control.description) == 1
    filtered = CliRunner().invoke(app, [*args, "--min-severity", "high"])
    assert filtered.exit_code == 0, filtered.stderr
    assert control.description not in " ".join(filtered.stdout.split())


def test_batch_summary_counts_omitted_scopes_without_repeating_run_ids(tmp_path: Path) -> None:
    first = json.loads(_DELIVERY.read_bytes())["local"]
    second: dict[str, object] = {
        **first,
        "run_id": "a" * 32,
        "dkim": None,
        "author_domain": "qureddy.test",
    }
    path = tmp_path / "batch.json"
    path.write_text(json.dumps({"deliveries": [first, second]}), encoding="utf-8")
    result = CliRunner().invoke(app, ["scan", "email", str(path)])
    assert result.exit_code == 0, result.stderr
    omitted = " ".join(result.stdout.split()).partition("not run · ")[2].partition("Use -vvv")[0]
    assert "SMTP certificate (2)" in omitted
    assert first["run_id"] not in omitted
    assert str(second["run_id"]) not in omitted
