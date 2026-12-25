# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""One saved owner per record. No policy text or association bytes cross the boundary."""

from __future__ import annotations

import pytest
from pydantic import TypeAdapter, ValidationError

from qureddy.core.dns import DNSRecord
from qureddy.core.dns_policy import CAADetail, DNSPolicyDetail, TLSADetail, policy_metadata


def _row(rrtype: str, *values: str) -> DNSRecord:
    return DNSRecord.model_validate(
        {
            "name": "qureddy.test",
            "rrtype": rrtype,
            "status": "answer" if values else "nodata",
            "values": values,
            "observed_at": "2026-12-24T12:00:00Z",
            "source": "fixture",
        }
    )


def test_caa_wildcard_precedence_and_additive_issuers() -> None:
    values = (
        '0 issue ";"',
        '0 ISSUE "CA.example; account=private123"',
        '0 issue "ca.example"',
        '0 issuewild ";"',
        '0 iodef "mailto:private@example.org"',
        '0 iodef "https://report.example/private"',
        '128 privateTag "private data"',
    )
    (detail,) = policy_metadata(_row("CAA", *values))
    assert isinstance(detail, CAADetail)
    assert (detail.issue, detail.issue_issuers) == ("issuers_listed", 1)
    assert (detail.wildcard, detail.wildcard_issuers) == ("no_issuance", 0)
    assert detail.wildcard_source == "issuewild"
    assert detail.unknown_critical == 1
    assert detail.iodef_schemes == ("https", "mailto")
    public = detail.model_dump_json() + detail.display()
    assert all(token not in public for token in ("private", "@", "://", "ca.example"))
    assert TypeAdapter(DNSPolicyDetail).validate_json(detail.model_dump_json()) == detail
    assert policy_metadata(_row("CAA", *reversed(values))) == (detail,)


def test_caa_malformed_issue_is_empty_and_wildcard_inherits_issue() -> None:
    row = _row("CAA", '0 issue "bad..name"', '0 issue "ca.test; malformed"', '1 other "test"')
    (detail,) = policy_metadata(row)
    assert isinstance(detail, CAADetail)
    assert detail.issue == detail.wildcard == "no_issuance"
    assert detail.wildcard_source == "issue"
    assert detail.unknown_critical == 0


def test_issuewild_alone_leaves_non_wildcard_unspecified() -> None:
    (detail,) = policy_metadata(_row("CAA", '0 issuewild "ca.test"'))
    assert isinstance(detail, CAADetail)
    assert detail.issue == "absent"
    assert detail.wildcard == "issuers_listed"


def test_tlsa_reports_lengths_and_registry_fields_without_bytes() -> None:
    records = _row("TLSA", "3 1 1 " + "ab" * 32, "2 0 2 " + "ef" * 64, "0 1 0 30020101")
    details = policy_metadata(records)
    fields = {
        (d.usage, d.selector, d.matching_type, d.association_bytes)
        for d in details
        if isinstance(d, TLSADetail)
    }
    assert fields == {(3, 1, 1, 32), (2, 0, 2, 64), (0, 1, 0, 4)}
    public = "".join(d.model_dump_json() + d.display() for d in details)
    assert all(term in public for term in ("DANE-EE", "SPKI", "SHA-256", "SHA-512"))
    assert all(token not in public for token in ("ababab", "efefef", "30020101"))
    with pytest.raises(ValidationError):
        TLSADetail(usage=3, selector=1, matching_type=1, association_bytes=4)


def test_negative_or_unrelated_answers_have_no_policy_detail() -> None:
    assert policy_metadata(_row("CAA")) == ()
    assert policy_metadata(_row("TLSA")) == ()
    assert policy_metadata(_row("TXT", "private")) == ()


@pytest.mark.parametrize(
    ("kind", "value"),
    [
        ("CAA", '256 issue "private.example"'),
        ("CAA", '0 bad_tag "private"'),
        ("CAA", '0 iodef "ftp://private.test/report"'),
        ("TLSA", "3 1 1 1234"),
        ("TLSA", "0 0 0"),
    ],
)
def test_invalid_rdata_diagnostic_omits_payload(kind: str, value: str) -> None:
    with pytest.raises(ValueError, match=rf"^Invalid saved {kind} record\.$"):
        policy_metadata(_row(kind, value))
