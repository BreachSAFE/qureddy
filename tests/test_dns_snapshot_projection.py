# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved DNS snapshot → redacted Rich observations and native JSONL summary."""

from __future__ import annotations

import json
from base64 import b64encode
from io import StringIO
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from qureddy.output.jsonl import render_jsonl
from qureddy.scanners.dns.report import import_dns
from qureddy.scanners.email.report import import_email
from tests.test_dns_rich import _render

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult

_DOMAIN = "qureddy.test"
_DS = "12345 15 2 " + "ab" * 32


def _snapshot(tmp_path: Path, kind: str, value: str, ttl: int | None = None) -> ScanResult:
    """Exercise the actual importer with one question and a known source timestamp."""
    row = {
        "name": f"_25._tcp.mx.{_DOMAIN}" if kind == "TLSA" else _DOMAIN,
        "rrtype": kind,
        "source": "archive",
        "observed_at": "2026-12-24T12:00:00Z",
        "values": [value],
        "ttl": ttl,
    }
    path = tmp_path / "snapshot.json"
    path.write_text(json.dumps({"domain": _DOMAIN, "dns": [row]}), encoding="utf-8")
    return import_dns(path)


@pytest.mark.parametrize(
    ("kind", "value", "private"),
    [
        ("DS", _DS, "ab" * 16),
        # Fixed-width placeholders exercise redaction without a real key or signature.
        ("DNSKEY", "257 3 15 " + b64encode(bytes(32)).decode(), "A" * 16),
        (
            "RRSIG",
            "MX 15 2 300 20261231000000 20261201000000 12345 qureddy.test. "
            + b64encode(bytes(64)).decode(),
            "A" * 16,
        ),
        ("CAA", '0 issue "ca.example"', "ca.example"),
        ("TLSA", "3 1 1 " + "cd" * 32, "cd" * 16),
    ],
)
def test_rich_projects_only_typed_metadata(
    tmp_path: Path, kind: str, value: str, private: str
) -> None:
    """The same redacted detail belongs to compact and verbose DNS rows exactly once."""
    report = _snapshot(tmp_path, kind, value)
    row = report.evidence[0].dns
    assert row is not None
    (metadata,) = row.details
    expected = "".join(metadata.display().split())
    assert expected
    for verbosity in (0, 3):
        text = "".join(_render(report, verbosity=verbosity).split())
        assert text.count(expected) == 1
        assert private not in text


@pytest.mark.parametrize(("ttl", "label"), [(None, "TTL —"), (0, "TTL 0s")])
def test_verbose_dns_retains_source_and_lifetime(
    tmp_path: Path, ttl: int | None, label: str
) -> None:
    """Zero is a real lifetime. An absent TTL is unknown."""
    report = _snapshot(tmp_path, "TXT", "private-contact@qureddy.test", ttl)
    text = _render(report, verbosity=3)
    table = text.partition("DNS observations ·")[2].partition("Traceability")[0]
    assert label in table
    assert "archive" in table
    assert "2026-12-24" in table
    assert "private-contact@" not in text


def test_unrelated_notes_are_excluded_from_the_inventory(tmp_path: Path) -> None:
    """A free-text note cannot add inventory metadata to the compact table."""
    report = _snapshot(tmp_path, "DS", _DS)
    item = report.evidence[0]
    changed = item.model_copy(update={"notes": (*item.notes, "[red]unrelated-note[/red]")})
    assert "unrelated-note" not in _render(report.model_copy(update={"evidence": (changed,)}))


def test_dns_jsonl_preserves_redacted_evidence_without_findings(tmp_path: Path) -> None:
    """One summary retains the DNS facts even if there are no finding records."""
    report = _snapshot(tmp_path, "DS", _DS)
    stream = StringIO()
    render_jsonl(report, stream)
    (line,) = stream.getvalue().splitlines()
    summary = json.loads(line)
    assert summary["type"] == "scan_summary"
    assert summary["dns_evidence"] == report.model_dump(mode="json")["evidence"]
    assert summary["dns_evidence"][0]["dns"]["details"]
    assert "ab" * 16 not in line
    assert "email_evidence" not in summary


def test_email_jsonl_preserves_the_existing_evidence_scope() -> None:
    """Reused DNS observations still belong to one email projection."""
    path = Path(__file__).parent / "fixtures/email/profiles/qureddy.test.json"
    report = import_email(None, path)
    stream = StringIO()
    render_jsonl(report, stream)
    summary = json.loads(stream.getvalue().splitlines()[-1])
    assert summary["email_evidence"] == report.model_dump(mode="json")["evidence"]
    assert "dns_evidence" not in summary
