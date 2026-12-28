# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved DNS observations → canonical, redacted report data for any asset."""

from __future__ import annotations

import pytest

from qureddy.core.coverage import CoverageState
from qureddy.core.dns import DNSRecord
from qureddy.core.dns_publication import DNSPublication
from qureddy.core.models import Asset, Evidence
from qureddy.scanners.common.dns_evidence import dns_coverage, dns_evidence


def _record(name: str, *, status: str = "answer", dnssec: str = "indeterminate") -> DNSRecord:
    return DNSRecord.model_validate(
        {
            "name": name,
            "rrtype": "TXT",
            "source": "fixture",
            "observed_at": "2026-12-24T21:53:53Z",
            "status": status,
            "dnssec": dnssec,
            "values": ["private@qureddy.test"] if status == "answer" else [],
        }
    )


@pytest.mark.parametrize("protocol", ["email", "dns"])
def test_dns_evidence_preserves_asset_and_omits_values(protocol: str) -> None:
    asset = Asset(
        id="domain",
        asset_type=f"{protocol}.domain",
        locator="email://qureddy.test" if protocol == "email" else "qureddy:dns:qureddy.test",
        display_name="qureddy.test",
        protocol=protocol,
    )
    first = _record("_example.qureddy.test")
    second = _record("qureddy.test", status="nodata")
    rows = tuple(dns_evidence((second, first), asset))
    assert rows == tuple(dns_evidence((first, second), asset))
    spf = DNSPublication(control="spf", state="missing") if protocol == "dns" else None
    assert [item.dns for item in rows] == [first.observation(), second.observation(publication=spf)]
    for item, record in zip(rows, (first, second), strict=True):
        assert item.asset_id == asset.id
        assert item.protocol == "dns"
        assert item.id == f"dns-TXT-{record.name}"
        assert item.dns is not None
        if record.status == "answer":
            assert item.dns.rrset_sha256 == record.digest
            assert item.notes == (f"RRset SHA-256 {record.digest}",)
        else:
            assert "rrset_sha256" not in item.dns.model_dump()
            assert not item.notes
        assert item.source == record.source
        public = item.model_dump_json()
        assert "private@" not in public
        assert "values" not in public
        assert Evidence.model_validate_json(public) == item


@pytest.mark.parametrize(
    ("status", "dnssec", "usable"),
    [
        ("answer", "secure", True),
        ("answer", "insecure", True),
        ("nodata", "indeterminate", True),
        ("nxdomain", "secure", True),
        ("error", "indeterminate", False),
        ("answer", "bogus", False),
        ("nodata", "bogus", False),
    ],
)
def test_coverage_measures_availability_independently_of_trust(
    status: str, dnssec: str, usable: bool
) -> None:
    record = _record("qureddy.test", status=status, dnssec=dnssec)
    assert record.usable_response is usable
    assert record.observation().usable_response is usable
    coverage = dns_coverage((record,), collector="import", scope="saved records")
    assert coverage.state == (CoverageState.COMPLETE if usable else CoverageState.FAILED)
    assert record.dnssec == dnssec
    assert record.status == status


def test_coverage_identifies_partial_and_unexamined_inputs() -> None:
    records = (_record("qureddy.test"), _record("_example.qureddy.test", status="error"))
    coverage = dns_coverage(records, collector="import", scope="saved records")
    assert coverage.state == CoverageState.PARTIAL
    assert coverage.scope == "saved records"
    assert coverage.collector == "import"
    assert coverage.reason == "2 questions, 1 unusable"
    assert (
        dns_coverage((), collector="import", scope="saved records").state == CoverageState.NOT_RUN
    )
