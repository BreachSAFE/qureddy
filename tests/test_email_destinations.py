# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""RFC 8460 permits HTTPS destinations whose paths may identify a recipient."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from qureddy.cli import app
from qureddy.core.email_policy import ReportDestinations

_RECEIPT = Path(__file__).parent / "fixtures/email/delivery.json"


@pytest.mark.parametrize("fmt", ["rich4", "json", "jsonl", "cbom", "nuclei", "csv"])
def test_sanitize_report_origin(tmp_path: Path, fmt: str) -> None:
    """No path, fragment or query escapes the input model."""
    raw = json.loads(_RECEIPT.read_bytes())
    raw["local"]["contacts"]["tls_reports"].append(
        "https://Reports.example:8443/private-marker?x=private-marker#private-marker"
    )
    path = tmp_path / "mixed destinations.json"
    path.write_text(json.dumps(raw))
    args = ["scan", "email", "qureddy.test", "--evidence", str(path), "--format", fmt]
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 0, result.output
    assert "private-marker" not in result.output
    if fmt == "json":
        observed = json.loads(result.stdout)["evidence"][1]["email"]["contacts"]
        assert observed["tls_reports"] == [
            "mailto:tls@qureddy.test",
            "https://reports.example:8443",
        ]


@pytest.mark.parametrize(
    "value",
    ["http://reports.test", "https://user@reports.test", "https:///x", "https://bad:99999", ""],
)
def test_invalid_tls_report(value: str) -> None:
    with pytest.raises(ValidationError):
        ReportDestinations(administrator=None, dmarc_reports=(), tls_reports=(value,))


@pytest.mark.parametrize("destination", ["https://example.test", "reports..daily@example.test"])
def test_dmarc_requires_a_mailbox(destination: str) -> None:
    with pytest.raises(ValidationError):
        ReportDestinations(administrator=None, dmarc_reports=(destination,), tls_reports=())


def test_tls_list_whitespace_and_duplicate_uris() -> None:
    """RFC 8460 §3 permits spaces and tabs around URI separators in the source list."""
    contacts = ReportDestinations(
        administrator=None,
        dmarc_reports=("dmarc@qureddy.test",),
        tls_reports=(
            "MAILTO:tls@QUREDDY.test ",
            "\thttps://reports.example/one ",
            " mailto:tls@qureddy.test",
            "https://REPORTS.example/two",
            "mailto:TLS@qureddy.test",
        ),
    )
    assert contacts.tls_reports == (
        "mailto:tls@qureddy.test",
        "https://reports.example",
        "mailto:TLS@qureddy.test",
    )
    assert contacts.dmarc_reports == ("dmarc@qureddy.test",)


def test_valid_encoded_tls_destinations() -> None:
    """RFC 8460 §3 delimiters may be encoded within a single destination."""
    contacts = ReportDestinations(
        administrator=None,
        dmarc_reports=("dmarc@qureddy.test",),
        tls_reports=(
            "mailto:tls'reports@qureddy.test",
            "mailto:ops%21alerts@qureddy.test",
            "mailto:ops%2Fteam%26tls%3Ddaily@qureddy.test",
            "https://reports.example/a%2Cb?name=a%3Bb#%21",
            "https://[2001:db8::1]:8443/ingest",
            "https://reports.example./ingest",
        ),
    )
    assert contacts.tls_reports == (
        "mailto:tls'reports@qureddy.test",
        "mailto:ops%21alerts@qureddy.test",
        "mailto:ops%2Fteam%26tls%3Ddaily@qureddy.test",
        "https://reports.example",
        "https://[2001:db8::1]:8443",
        "https://reports.example.",
    )


def test_published_tls_report_destinations() -> None:
    """RFC 8460 §3.1. A saved list can contain both example destinations."""
    contacts = ReportDestinations(
        administrator=None,
        dmarc_reports=(),
        tls_reports=("mailto:reports@example.com", "https://reporting.example.com/v1/tlsrpt"),
    )
    assert contacts.tls_reports == ("mailto:reports@example.com", "https://reporting.example.com")


@pytest.mark.parametrize(
    "address",
    [
        "mailto:gorby%25kremvax@example.com",
        "mailto:Mike%26family@example.org",
        "mailto:%22not%40me%22@example.org",
        "mailto:%22oh%5C%5Cno%22@example.org",
        "mailto:%22%5C%5C%5C%22it's%5C%20ugly%5C%5C%5C%22%22@example.org",
        "mailto:%22ops%22@example.org",
        "mailto:Mike&family@example.org",
        "mailto:ops=team@example.org",
    ],
)
def test_mailto_address_spelling(address: str) -> None:
    """RFC 6068 §§6.1-6.2 and verified erratum 7919. Preserve the URI's local part."""
    contacts = ReportDestinations(administrator=None, dmarc_reports=(), tls_reports=(address,))
    assert contacts.tls_reports == (address,)


def test_mailto_domain_normalization() -> None:
    """RFC 6068 §6.3's UTF-8 domain and its A-label identify the same reporting mailbox."""
    contacts = ReportDestinations(
        administrator=None,
        dmarc_reports=(),
        tls_reports=(
            "mailto:user@%E7%B4%8D%E8%B1%86.example.org",
            "mailto:user@xn--99zt52a.example.org",
            "mailto:foo@%65xample.org",
            "mailto:foo@%31.2.3",
        ),
    )
    assert contacts.tls_reports == (
        "mailto:user@xn--99zt52a.example.org",
        "mailto:foo@example.org",
        "mailto:foo@1.2.3",
    )


@pytest.mark.parametrize("urls", [(), ("https://reports.example/a", "https://REPORTS.example/b")])
def test_https_only_or_empty(urls: tuple[str, ...]) -> None:
    """Different private paths may normalize to the same TLS-RPT destination."""
    contacts = ReportDestinations(administrator=None, dmarc_reports=(), tls_reports=urls)
    assert contacts.tls_reports == (("https://reports.example",) if urls else ())
    assert contacts.administrator is None


@pytest.mark.parametrize(
    "destination",
    [
        "http://reports.test/private-marker",
        "https://reports.test/private-marker%ZZ",
        "https://reports.test/?private-marker=%",
        "https://reports.test/private-marker,second",
        "https://reports.test/private-marker;second",
        "https://reports.test/private-marker!second",
        "https://reports.test/private-marker|second",
        "https://reports.test/private-marker[second]",
        "https://reports.test/private-marker#first#second",
        "https://reports..test/private-marker",
        "https://reports.test/private-marker\n",
        "private-marker@qureddy.test",
        "mailto:private-marker/tls@qureddy.test",
        "mailto:private-marker&tls@qureddy.test?subject=test",
        "mailto:private-marker=tls@qureddy.test?cc=ops@example.org&body=test",
        "mailto:private-marker@%FF.example.org",
        "mailto:private-marker@\u212a.example.org",
        "mailto:private-marker@%2565xample.org",
        "mailto:private-marker@%65xample.org?subject=test",
        "mailto:private-marker@bad%2Fhost.example.org",
        "mailto:private-marker@%65xample.org#fragment",
        "mailto:%22private-marker%22(comment)@qureddy.test",
        "mailto:%22private-marker%22@qureddy.test(comment)",
        "mailto:%22private-marker%09team%22@example.org",
        "mailto:%22private-marker%20team%22@example.org",
        "mailto:private-marker%20team@example.org",
        "mailto:private-marker%40qureddy.test",
        "mailto:private-marker..daily@qureddy.test",
        "mailto:private-marker%2E.daily@qureddy.test",
        "mailto:private-marker@qureddy..test",
        "mailto:private-marker!daily@qureddy.test",
        "mailto:private-marker%XX@qureddy.test",
        "mailto:private-marker@qureddy.test?subject=details",
        "mailto:private-marker(comment)@qureddy.test",
        "mailto:private-marker@-invalid.example",
    ],
)
def test_invalid_destination_preserves_output(tmp_path: Path, destination: str) -> None:
    """A bad second destination invalidates the receipt before any export starts."""
    raw = json.loads(_RECEIPT.read_bytes())
    raw["local"]["contacts"]["tls_reports"].append(destination)
    source = tmp_path / "mail.json"
    source.write_text(json.dumps(raw))
    report = tmp_path / "existing report.json"
    report.write_bytes(b"last good report")
    args = ["scan", "email", "qureddy.test", "--evidence", str(source), "-o", str(report)]
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 4
    assert not result.stdout
    assert "private-marker" not in result.stderr
    assert report.read_bytes() == b"last good report"
