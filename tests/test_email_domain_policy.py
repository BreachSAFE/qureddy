# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved DNS observations -> policy summaries. The delivery fixture lacks DNS error cases.

Synthetic RRsets below exercise RFC boundaries without access to a DNS resolver.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

import pytest

from qureddy.core.dns import DNSRecord
from qureddy.scanners.email.domain_policy import assess_domain

DOMAIN = "qureddy.test"
STS = "version: STSv1\nmode: enforce\nmx: *.qureddy.test\nmax_age: 604800\n"
DMARC = "_dmarc.qureddy.test"
PARENT = "v=DMARC1; p=reject; sp=quarantine; np=none; psd=n"


def dns(
    name: str,
    *values: str,
    rrtype: Literal["TXT", "MX", "TLSA"] = "TXT",
    status: str = "answer",
    dnssec: str = "indeterminate",
) -> DNSRecord:
    return DNSRecord.model_validate(
        {
            "name": name,
            "rrtype": rrtype,
            "values": values,
            "status": status,
            "dnssec": dnssec,
            "observed_at": "2026-12-24T21:53:53Z",
            "source": "fixture",
        }
    )


def results(*records: DNSRecord, target: str = DOMAIN, sts: str | None = None) -> dict[str, str]:
    _, checks, _ = assess_domain(target, records, sts)
    return {key: detail for key, _, detail in checks}


def test_saved_lab_policy_and_report_destinations_keep_mailboxes_private() -> None:
    path = Path(__file__).parent / "fixtures" / "email" / "delivery.json"
    saved = json.loads(path.read_bytes())["local"]
    policy = saved["policy"]
    contacts = saved["contacts"]
    rows = results(
        dns(DOMAIN, policy["spf"]),
        dns(DMARC, f"v=DMARC1; p={policy['dmarc']}; rua=mailto:{contacts['dmarc_reports'][0]}"),
        dns(f"_smtp._tls.{DOMAIN}", f"v=TLSRPTv1; rua={contacts['tls_reports'][0]}"),
    )
    assert "-all" in rows["email.spf.observed"]
    assert "reject" in rows["email.dmarc.observed"]
    assert "email.dmarc.rua.observed" in rows
    assert "email.tls_rpt.observed" in rows
    assert "@" not in str(rows)


@pytest.mark.parametrize("status", ["error", "nodata", "nxdomain"])
def test_absent_saved_answers_and_resolution_failures_differ(status: str) -> None:
    rows = results(dns(DOMAIN, status=status))
    expected = "unassessed" if status == "error" else "missing"
    assert f"email.spf.{expected}" in rows
    assert "email.spf.unassessed" in results()
    assert "email.spf.unassessed" in results(dns(DOMAIN, "v=spf1 -all", dnssec="bogus"))


@pytest.mark.parametrize(
    ("values", "status", "text"),
    [
        (("V=SPF1 IP4:127.0.0.1 -ALL",), "observed", "-all"),
        (("v=spf1 +all",), "review", "+all"),
        (("v=spf1 ~all",), "review", "~all"),
        (("v=spf1 ?all",), "review", "?all"),
        (("v=spf1 -all +all",), "observed", "-all"),
        (("v=spf1 redirect=other.test",), "delegated", "redirect"),
        (("v=spf1",), "review", "neutral"),
        (("v=spf1 unknown:foo -all",), "invalid", "mechanism"),
        (("v=spf1 ip4:wrong -all",), "invalid", "mechanism"),
        (("v=spf10 +all",), "missing", "SPF"),
        (("v=spf1 -all", "v=spf1 +all"), "invalid", "Multiple"),
    ],
)
def test_spf_reports_static_policy_not_a_receiver_verdict(
    values: tuple[str, ...], status: str, text: str
) -> None:
    assert text in results(dns(DOMAIN, *values))[f"email.spf.{status}"]


@pytest.mark.parametrize(
    ("status", "expected"),
    [("nodata", "sp=quarantine"), ("nxdomain", "np=none"), ("error", "unknown")],
)
def test_dmarc_uses_author_existence_not_policy_owner_existence(status: str, expected: str) -> None:
    sub = f"sub.{DOMAIN}"
    rows = results(
        dns(f"_dmarc.{sub}", status="nxdomain"),
        dns(sub, status=status),
        dns(DMARC, PARENT),
        target=sub,
    )
    assert expected in next(value for key, value in rows.items() if key.startswith("email.dmarc."))


def test_dmarc_incomplete_tree_does_not_guess_or_inherit_over_an_error() -> None:
    sub = f"sub.{DOMAIN}"
    assert "email.dmarc.unassessed" in results(dns(DMARC, PARENT), target=sub)
    assert "email.dmarc.unassessed" in results(dns(DMARC, status="error"))
    assert "email.dmarc.missing" in results(
        dns(DMARC, status="nodata"), dns("_dmarc.test", status="nodata")
    )


@pytest.mark.parametrize(
    ("record", "status", "text"),
    [
        ("v=DMARC1; p=reject; t=y", "review", "quarantine"),
        ("v=DMARC1; p=reject; adkim=s; aspf=s", "observed", "adkim=s"),
        ("v=DMARC1; p=none", "review", "p=none"),
        ("v=DMARC1; p=invalid", "invalid", "invalid"),
        ("v=DMARC1; p=invalid; rua=mailto:r@qureddy.test", "review", "p=none"),
        ("v=DMARC1; p=reject; sp=wrong", "invalid", "invalid"),
        ("v=DMARC1; p=reject; p=none", "invalid", "duplicate"),
    ],
)
def test_dmarc_tags_and_testing_policy(record: str, status: str, text: str) -> None:
    assert text in results(dns(DMARC, record))[f"email.dmarc.{status}"]


@pytest.mark.parametrize("tag", ["rua", "ruf"])
def test_external_approval_binds_publisher_tag_and_destination_host(tag: str) -> None:
    policy = dns(DMARC, f"v=DMARC1; p=reject; psd=n; {tag}=mailto:reports@partner.example")
    owner = "qureddy.test._report._dmarc.partner.example"
    assert f"email.dmarc.{tag}.unassessed" in results(policy)
    assert f"email.dmarc.{tag}.observed" in results(policy, dns(owner, "v=DMARC1"))
    assert f"email.dmarc.{tag}.unauthorized" in results(policy, dns(owner, status="nodata"))
    override = dns(owner, f"v=DMARC1; {tag}=mailto:r@different.example")
    assert f"email.dmarc.{tag}.unauthorized" in results(policy, override)
    assert "@" not in str(results(policy, override))


@pytest.mark.parametrize(
    ("values", "status"),
    [
        (("v=TLSRPTv1; rua=mailto:t@x.test,https://x.test/a?b=secret",), "observed"),
        (("v=TLSRPTv1;other=1;rua=mailto:t@x.test",), "observed"),
        (("v=TLSRPTv1; rua=https://x.test/a!b",), "invalid"),
        (("v=TLSRPTv1; rua=mailto:bad",), "invalid"),
        (("v=TLSRPTv1; other=1",), "invalid"),
        (("v=TLSRPTv1; rua=mailto:t@x.test", "v=TLSRPTv1; rua=mailto:v@x.test"), "invalid"),
    ],
)
def test_tls_rpt_redacts_paths_and_mailboxes(values: tuple[str, ...], status: str) -> None:
    rows = results(dns(f"_smtp._tls.{DOMAIN}", *values))
    assert f"email.tls_rpt.{status}" in rows
    assert "secret" not in str(rows)
    assert "@" not in str(rows)


@pytest.mark.parametrize(
    ("policy", "mx", "status", "text"),
    [
        (STS, "mail.qureddy.test", "unverified", "enforce"),
        (STS.replace("\n", "\r\n"), "MAIL.qureddy.test", "unverified", "enforce"),
        (STS + "mode: testing\n", "mail.qureddy.test", "unverified", "enforce"),
        (STS.replace("enforce", "testing"), "mail.qureddy.test", "testing", "testing"),
        (STS.replace("604800", "31557601"), "mail.qureddy.test", "invalid", "max_age"),
        (STS, "a.b.qureddy.test", "mismatch", "0/1"),
        (STS, "qureddy.test", "mismatch", "0/1"),
        (None, "qureddy.test", "indicator", "policy"),
    ],
)
def test_saved_mta_sts_syntax_and_single_label_mx_matching(
    policy: str | None, mx: str, status: str, text: str
) -> None:
    rows = results(
        dns(f"_mta-sts.{DOMAIN}", "v=STSv1; id=one;"),
        dns(DOMAIN, f"10 {mx}.", rrtype="MX"),
        sts=policy,
    )
    assert text in rows[f"email.mta_sts.{status}"]


def test_saved_mta_sts_does_not_assert_successful_https_retrieval() -> None:
    assert "email.mta_sts.unassessed" in results(sts=STS)
    assert "email.mta_sts.invalid" in results(dns(f"_mta-sts.{DOMAIN}", "v=STSv1; id=?"))


@pytest.mark.parametrize("uri", ["mailto:t%40qureddy.test", "mailto:t@qureddy.test!10m"])
def test_reporting_uri_reuses_decoded_mailbox_domain(uri: str) -> None:
    rows = results(dns(DMARC, f"v=DMARC1; p=reject; rua={uri}"))
    assert "1 internal" in rows["email.dmarc.rua.observed"]


def test_unrelated_bad_reporting_domain_record_does_not_change_the_policy_verdict() -> None:
    rows = results(
        dns(DMARC, "v=DMARC1; p=reject; rua=mailto:t@else.test"),
        dns("_dmarc.else.test", "v=DMARC1; p=none; p=reject"),
    )
    assert "email.dmarc.observed" in rows
    assert "email.dmarc.invalid" not in rows
    assert "email.dmarc.rua.unassessed" in rows


def test_psd_y_preserves_organizational_domain_policy() -> None:
    sub = f"sub.{DOMAIN}"
    rows = results(
        dns(f"_dmarc.{sub}", status="nodata"),
        dns(sub, status="nodata"),
        dns(DMARC, "v=DMARC1; p=none; sp=reject"),
        dns("_dmarc.test", "v=DMARC1; p=none; psd=y"),
        target=sub,
    )
    assert "sp=reject" in rows["email.dmarc.observed"]


def test_multiple_author_records_are_discarded_before_the_parent_walk() -> None:
    sub = f"sub.{DOMAIN}"
    rows = results(
        dns(f"_dmarc.{sub}", "v=DMARC1; p=reject", "v=DMARC1; p=none"),
        dns(DMARC, "v=DMARC1; p=quarantine; psd=n"),
        target=sub,
    )
    assert "p=quarantine" in rows["email.dmarc.observed"]


def test_deep_author_tree_skips_to_last_seven_labels() -> None:
    sub = "a.b.c.d.e.f.g.qureddy.test"
    rows = results(
        dns(f"_dmarc.{sub}", status="nodata"),
        dns("_dmarc.c.d.e.f.g.qureddy.test", "v=DMARC1; p=reject; psd=n"),
        target=sub,
    )
    assert "p=reject" in rows["email.dmarc.observed"]


def test_reporting_authorization_same_organizational_domain() -> None:
    rows = results(
        dns(DMARC, "v=DMARC1; p=reject; psd=n; rua=mailto:t@child.qureddy.test"),
        dns("_dmarc.child.qureddy.test", status="nodata"),
    )
    assert "1 internal" in rows["email.dmarc.rua.observed"]


@pytest.mark.parametrize(
    "directive", ["a/33", "mx//129", "ip6:fe80::1%bad", "mx:example.test/50//64"]
)
def test_bad_spf_prefixes_do_not_inherit_a_valid_looking_fallback(directive: str) -> None:
    assert "email.spf.invalid" in results(dns(DOMAIN, f"v=spf1 {directive} -all"))


@pytest.mark.parametrize(
    "mx", ["0 .", "65536 mx.example.org.", "a mail.example.com.", "5 _mx.example.com."]
)
def test_malformed_or_conflicting_null_mx_does_not_boost_coverage(mx: str) -> None:
    rows = results(
        dns(f"_mta-sts.{DOMAIN}", "v=STSv1; id=one"),
        dns(DOMAIN, mx, "10 mail.qureddy.test.", rrtype="MX"),
        sts=STS,
    )
    assert "email.mta_sts.invalid" in rows


@pytest.mark.parametrize(
    ("record", "dnssec", "status", "detail"),
    [
        ("3 1 1 " + "aa" * 32, "secure", "observed", "1/1"),
        ("2 0 2 " + "bb" * 64, "secure", "observed", "1/1"),
        ("3 1 1 " + "ab" * 31, "secure", "invalid", "malformed"),
        ("3 1 1 " + "xx" * 32, "secure", "invalid", "malformed"),
        ("1 1 1 " + "cd" * 32, "secure", "review", "unsupported"),
        ("3 1 1 " + "ab" * 32, "insecure", "review", "insecure"),
        ("3 1 1 " + "ab" * 32, "bogus", "invalid", "bogus"),
        ("3 1 1 " + "ab" * 32, "indeterminate", "unassessed", "indeterminate"),
    ],
)
def test_dane_reports_only_saved_smtp_records(
    record: str, dnssec: str, status: str, detail: str
) -> None:
    rows = results(
        dns(DOMAIN, "10 mx.qureddy.test.", rrtype="MX", dnssec="secure"),
        dns("_25._tcp.mx.qureddy.test", record, rrtype="TLSA", dnssec=dnssec),
        dns("_25._tcp.unrelated.test", "3 1 1 ab", rrtype="TLSA", dnssec="secure"),
    )
    message = rows[f"email.dane.{status}"]
    assert detail in message
    assert "certificate match unverified" in message
    assert record not in message


def test_dane_reports_unobserved_secondary_mx_and_does_not_count_other_ports() -> None:
    rows = results(
        dns(DOMAIN, "10 a.test.", "20 b.test.", rrtype="MX", dnssec="secure"),
        dns("_25._tcp.a.test", "3 1 1 " + "de" * 32, rrtype="TLSA", dnssec="secure"),
        dns("_443._tcp.b.test", "3 1 1 " + "ab" * 32, rrtype="TLSA", dnssec="secure"),
    )
    assert "1/2" in rows["email.dane.unassessed"]


def test_dane_only_uses_implicit_mx_on_confirmed_nodata() -> None:
    record = dns(f"_25._tcp.{DOMAIN}", "3 1 1 " + "de" * 32, rrtype="TLSA", dnssec="secure")
    assert "email.dane.unassessed" in results(record)
    assert "email.dane.not_applicable" in results(dns(DOMAIN, "0 .", rrtype="MX"), record)
    negative = dns(DOMAIN, rrtype="MX", status="nodata", dnssec="secure")
    assert "email.dane.observed" in results(negative, record)
    assert "email.dane.missing" in results(
        negative, dns(f"_25._tcp.{DOMAIN}", rrtype="TLSA", status="nodata", dnssec="secure")
    )


@pytest.mark.parametrize("prefix", ["a/01", "mx//012", "ip4:127.0.0.1/08", "ip6:::1/064"])
def test_spf_cidr_prefixes_follow_rfc7208_decimal_grammar(prefix: str) -> None:
    assert "email.spf.invalid" in results(dns(DOMAIN, f"v=spf1 {prefix} -all"))


def test_spf_dual_cidr_and_single_zero_prefix_remain_legal() -> None:
    assert "email.spf.observed" in results(dns(DOMAIN, "v=spf1 a/0//128 mx/32//0 -all"))


@pytest.mark.parametrize("record", ["v=spf1 exp=one.test exp=two.test", "v=spf1 redirect="])
def test_spf_reserved_modifiers_require_a_single_nonempty_value(record: str) -> None:
    assert "email.spf.invalid" in results(dns(DOMAIN, record))


def test_dmarc_inapplicable_extension_tags_do_not_affect_policy() -> None:
    saved = dns(DMARC, "v=DMARC1; p=reject; example=1; example=2")
    assert "email.dmarc.observed" in results(saved)


def test_dane_summary_distinguishes_mx_and_tlsa_dnssec() -> None:
    rows = results(
        dns(DOMAIN, "10 mx.qureddy.test.", rrtype="MX", dnssec="insecure"),
        dns("_25._tcp.mx.qureddy.test", "3 1 1 " + "ab" * 32, rrtype="TLSA", dnssec="secure"),
    )
    assert "MX DNSSEC insecure" in rows["email.dane.review"]
