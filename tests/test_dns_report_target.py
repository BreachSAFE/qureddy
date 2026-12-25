# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Portless report subjects retain their own identity across serialization and rendering."""

from __future__ import annotations

from io import StringIO
from pathlib import Path

import pytest
from pydantic import TypeAdapter, ValidationError

from qureddy.core.models import ScanResult
from qureddy.core.target_models import DNSDomainTarget, EmailDomainTarget, ReportTarget, ScanTarget
from qureddy.output.rich4.render import render_rich4
from qureddy.scanners.common.assets import build_domain_asset
from qureddy.scanners.dns.report import import_dns


def test_domain_identity_separates_dns_email_and_endpoint() -> None:
    dns = DNSDomainTarget.for_domain("QuReddy.Test.")
    mail = EmailDomainTarget(
        host="qureddy.test", original_input="qureddy.test", locator="email://qureddy.test"
    )
    assert dns.host == mail.host
    assert dns.locator == "qureddy:dns:qureddy.test"
    assert dns.transport_fields() == {}
    assert (
        build_domain_asset(dns).id == build_domain_asset(DNSDomainTarget.for_domain(mail.host)).id
    )
    assert build_domain_asset(dns).id != build_domain_asset(mail).id
    assert build_domain_asset(mail).asset_type == "email.domain"
    with pytest.raises(ValidationError):
        ScanTarget.model_validate(dns.model_dump())
    with pytest.raises(ValueError, match="message"):
        build_domain_asset(EmailDomainTarget.for_message("a" * 32))


@pytest.mark.parametrize(
    "change",
    [
        {"port": 53},
        {"sni": "resolver.test"},
        {"subject": "elsewhere.test"},
        {"starttls_mode": "smtp"},
        {"scheme": "tls"},
        {"scheme": "email"},
        {"host": "other.test"},
        {"original_input": "other.test"},
        {"locator": "dns://resolver.test/qureddy.test"},
    ],
)
def test_domain_report_rejects_conflicting_identities(change: dict[str, object]) -> None:
    data = DNSDomainTarget.for_domain("qureddy.test").model_dump()
    with pytest.raises(ValidationError):
        TypeAdapter(ReportTarget).validate_python({**data, **change})


@pytest.mark.parametrize("name", ["", "127.0.0.1", "::1", "x..test", "a.test:53", "_key.a.test"])
def test_domain_subject_is_distinct_from_an_owner_or_address(name: str) -> None:
    with pytest.raises(ValidationError):
        DNSDomainTarget.for_domain(name)


def test_dns_round_trip_and_rich_identity() -> None:
    result = import_dns(Path(__file__).parent / "fixtures/dns/snapshot.json")
    replay = ScanResult.model_validate_json(result.model_dump_json())
    assert replay == result
    assert isinstance(replay.target, DNSDomainTarget)
    assert replay.assets[0].asset_type == "dns.domain"
    assert replay.evidence[0].asset_id == replay.assets[0].id
    assert replay.scan.transport_mode is None
    output = StringIO()
    render_rich4(replay, output)
    text = output.getvalue()
    assert text.count("DNS observations · qureddy.test") == 1
    assert "nodata" in text
    assert "DNSSEC" in text
    assert "not_run" in text
    assert replay.coverage[1].scope == "Local chain validation"
    identity = text.split("Assessment")[0].lower().split()
    assert not {"port", "sni", "subject"}.intersection(identity)
