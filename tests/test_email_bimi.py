# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Published brand assertions -> scoped, redacted findings with no authentication credit."""

from __future__ import annotations

import gzip
import hashlib
import json
from pathlib import Path
from unittest.mock import patch

import pytest

from qureddy.core.dns import DNSRecord
from qureddy.core.models import Severity
from qureddy.scanners.email.bimi import collect_logo
from qureddy.scanners.email.report import check_publisher, import_email

_OWNER = "default._bimi.example.org"
_URL = "https://img.example.org/private.svg?ref=private"
_RECORD = f"v=BIMI1; l={_URL}; a=https://ca.example.org/private.pem;"
_LOGO = (
    b'<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps">'
    b'<title>Private</title><rect width="1" height="1" fill="red"/></svg>'
)


def _record(*values: str, status: str = "answer", dnssec: str = "secure") -> DNSRecord:
    return DNSRecord.model_validate(
        {
            "name": _OWNER,
            "rrtype": "TXT",
            "values": values,
            "status": status,
            "dnssec": dnssec,
            "observed_at": "2026-12-01T00:00:00Z",
            "source": "lab",
        }
    )


@pytest.mark.parametrize(
    ("record", "expected"),
    [
        (_record(_RECORD), "published"),
        (_record("v=BIMI1; l=; a=;"), "declined"),
        (_record("v=BIMI1;l=;a=https://ca.example.org/a.pem"), "evidence_only"),
        (_record("v=BIMI1; extra=yes; l=;"), "declined"),
        (_record("v=bimi1; l=;"), "not_published"),
        (_record("l=; v=BIMI1;"), "not_published"),
        (_record("v=BIMI1; a=;"), "invalid"),
        (_record("v=BIMI1; l=; l=;"), "invalid"),
        (_record("v=BIMI1; l=;", _RECORD), "invalid"),
        (_record("v=BIMI1; l=http://img.example.org/private.svg;"), "invalid"),
        (_record("v=BIMI1; l=https://img.example.org/private.png;"), "invalid"),
        (_record("v=BIMI1; l=; a=http://ca.example.org/a.pem"), "invalid"),
        (_record(status="nodata"), "not_published"),
        (_record(status="nxdomain"), "not_published"),
        (_record(status="error", dnssec="indeterminate"), "unassessed"),
        (_record(_RECORD, dnssec="bogus"), "unassessed"),
    ],
)
def test_offline_publication(tmp_path: Path, record: DNSRecord, expected: str) -> None:
    data = json.dumps({"domain": "example.org", "dns": [record.model_dump(mode="json")]}).encode()
    path = tmp_path / "report.json"
    path.write_bytes(data)
    with patch("socket.socket.connect") as connect, patch("dns.resolver.resolve_name") as resolve:
        result = import_email(None, path)
    connect.assert_not_called()
    resolve.assert_not_called()
    expected_types = {f"email.bimi.{expected}"}
    if record.dnssec == "bogus":
        expected_types.add("dns.dnssec.bogus.reported")
        (signal,) = [row for row in result.findings if row.rule_id == "dns.dnssec.bogus"]
        assert result.quscore_for(signal) is None
        assert result.summary.highest_severity == Severity.CRITICAL
    assert len(result.findings) == len(expected_types)
    assert {f.finding_type for f in result.findings} == expected_types
    assert all(f.evidence_ids == (result.evidence[0].id,) for f in result.findings)
    assert "private" not in result.model_dump_json().lower()
    assert result.summary.quscore is not None
    assert result.summary.quscore.score is None


def _answer(owner: str) -> DNSRecord:
    if owner == _OWNER:
        return _record(_RECORD)
    return _record(status="nodata").model_copy(update={"name": owner})


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        (_LOGO, "observed"),
        (gzip.compress(_LOGO), "observed"),
        (b"not an SVG", "invalid"),
        (gzip.compress(b"x" * 65536), "unassessed"),
        (b"\x1f\x8btruncated", "invalid"),
        (None, "unassessed"),
    ],
)
def test_live_logo_evidence(
    payload: bytes | None, expected: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("QUREDDY_DNS_MODE", "system")
    with (
        patch("qureddy.scanners.email.publisher.resolve_txt", side_effect=_answer),
        patch("qureddy.scanners.email.publisher.mail_routes", return_value=()),
        patch("qureddy.scanners.email.bimi.fetch_svg", return_value=payload) as fetch,
    ):
        result = check_publisher("example.org")
    fetch.assert_called_once_with(_URL)
    (logo,) = [f for f in result.findings if f.rule_id == "email.bimi.logo"]
    assert logo.finding_type == f"email.bimi.logo.{expected}"
    links = [row for row in result.evidence if row.id in logo.evidence_ids]
    assert [row.dns.name for row in links if row.dns] == [_OWNER]
    exported = result.model_dump_json()
    assert "private" not in exported.lower()
    assert len(links) == (2 if payload else 1)
    if payload:
        assert hashlib.sha256(payload).hexdigest() in exported
    assert result.summary.quscore is not None
    assert result.summary.quscore.score == 300


@pytest.mark.parametrize(
    "records",
    [
        (),
        (_record(_RECORD, dnssec="bogus"),),
        (_record("v=BIMI1; l=; a=;"),),
        (_record(_RECORD).model_copy(update={"name": "default._bimi.other.org"}),),
        (_record(status="error", dnssec="indeterminate"),),
    ],
)
def test_unusable_or_unrelated_assertions_never_fetch(records: tuple[DNSRecord, ...]) -> None:
    with patch("qureddy.scanners.email.bimi.fetch_svg") as fetch:
        assert collect_logo("example.org", records) is None
    fetch.assert_not_called()
