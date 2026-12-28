# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved receipts -> one DKIM finding per signature and distinct DMARC controls.

The delivery fixture provides the verifier result. Synthetic DNS records cover
the inherited, test and authorization cases missing from the fixture.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from qureddy.core.models import Severity
from qureddy.scanners.email.report import import_email
from tests._email_score import DKIM_REFERENCES

if TYPE_CHECKING:
    from qureddy.core.models import Finding, ScanResult

_DOMAIN = "qureddy.test"
_SUB = f"mail.{_DOMAIN}"
_FIXTURE = Path(__file__).parent / "fixtures/email/delivery.json"
_RFC = "https://www.rfc-editor.org/rfc/rfc"


def _scan(tmp_path: Path, data: object) -> ScanResult:
    source = tmp_path / "receipt.json"
    source.write_text(json.dumps(data), encoding="utf-8")
    return import_email(None, source)


def _one(result: ScanResult, rule: str) -> Finding:
    (finding,) = [row for row in result.findings if row.rule_id == rule]
    return finding


def _signature(tmp_path: Path, method: str, bits: int, verified: bool = True) -> Finding:
    data = json.loads(_FIXTURE.read_bytes())
    sig = data["local"]["dkim"]
    sig.update(signature_algorithm=method, verified=verified)
    sig["public_key"]["bits"] = bits
    return _one(_scan(tmp_path, data), "email.dkim.signature")


@pytest.mark.parametrize(
    ("bits", "reason", "severity"),
    [
        (1023, "below the 1024-bit minimum", Severity.HIGH),
        (1024, "below the 2048-bit recommendation", Severity.MEDIUM),
        (2047, "below the 2048-bit recommendation", Severity.MEDIUM),
    ],
)
def test_rsa_title_preserves_verifier_success_and_key_policy(
    tmp_path: Path, bits: int, reason: str, severity: Severity
) -> None:
    finding = _signature(tmp_path, "rsa-sha256", bits)
    assert f"RSA-{bits} {reason}" in finding.title
    assert "saved pass" in finding.title
    assert "RFC 8301" in finding.title
    assert finding.severity == severity
    assert f"{_RFC}8301.html#section-3.2" in finding.references


@pytest.mark.parametrize(("verified", "verdict"), [(True, "pass"), (False, "fail")])
def test_sha1_and_short_rsa_share_one_attributed_finding(
    tmp_path: Path, verified: bool, verdict: str
) -> None:
    finding = _signature(tmp_path, "rsa-sha1", 512, verified)
    assert finding.dkim
    assert finding.dkim.verdict == verdict
    assert f"saved {verdict}" in finding.title
    assert "RSA-SHA1 prohibited" in finding.title
    assert "RSA-512 below the 1024-bit minimum" in finding.title
    assert finding.severity == Severity.HIGH
    assert set(finding.references) == {
        f"{_RFC}8301.html#section-3.1",
        f"{_RFC}8301.html#section-3.2",
        *DKIM_REFERENCES,
    }


def test_sha1_does_not_hide_a_key_recommendation(tmp_path: Path) -> None:
    finding = _signature(tmp_path, "rsa-sha1", 1024)
    assert "RSA-SHA1 prohibited" in finding.title
    assert "RSA-1024 below the 2048-bit recommendation" in finding.title
    assert finding.severity == Severity.HIGH


def test_unchecked_sha1_declaration_cannot_imply_a_key_size(tmp_path: Path) -> None:
    data = json.loads(_FIXTURE.read_bytes())
    data["local"]["dkim"].update(
        signature_algorithm="rsa-sha1", verified=None, reason="unchecked", public_key=None
    )
    finding = _one(_scan(tmp_path, data), "email.dkim.signature")
    assert "DKIM (unchecked)" in finding.title
    assert "RSA-SHA1 prohibited" in finding.title
    assert "key unavailable" in finding.title
    assert finding.references == (f"{_RFC}8301.html#section-3.1", *DKIM_REFERENCES)


def test_acceptable_key_and_failed_verification_do_not_create_method_warning(
    tmp_path: Path,
) -> None:
    finding = _signature(tmp_path, "rsa-sha256", 2048, verified=False)
    assert "saved fail" in finding.title
    assert "below" not in finding.title
    assert "prohibited" not in finding.title


def _dns(name: str, value: str = "", *, status: str = "nodata") -> dict[str, object]:
    return {
        "name": name,
        "rrtype": "TXT",
        "status": "answer" if value else status,
        "values": [value] if value else [],
        "source": "fixture",
        "observed_at": "2026-12-24T21:53:53Z",
    }


def _policy(tmp_path: Path, content: str, existence: str = "") -> Finding:
    records = [_dns(f"_dmarc.{_DOMAIN}", content)]
    if existence:
        records.extend([_dns(f"_dmarc.{_SUB}"), _dns(_SUB, status=existence)])
    result = _scan(tmp_path, {"domain": _SUB if existence else _DOMAIN, "dns": records})
    return _one(result, "email.dmarc")


@pytest.mark.parametrize(
    ("record", "existence", "tag"),
    [
        ("v=DMARC1; p=none", "", "p=none"),
        ("v=DMARC1; rua=mailto:reports@qureddy.test", "", "implicit p=none"),
        ("v=DMARC1; p=reject; sp=none; psd=n", "nodata", "sp=none"),
        ("v=DMARC1; p=reject; np=none; psd=n", "nxdomain", "np=none"),
        ("v=DMARC1; p=none; t=y", "", "p=none"),
        ("v=DMARC1; p=invalid; rua=mailto:reports@qureddy.test", "", "effective p=none"),
    ],
)
def test_monitoring_warns_on_the_policy_applicable_to_this_author(
    tmp_path: Path, record: str, existence: str, tag: str
) -> None:
    finding = _policy(tmp_path, record, existence)
    assert finding.finding_type == "email.dmarc.review"
    assert finding.severity == Severity.MEDIUM
    assert tag in finding.title
    assert "monitoring only" in finding.title
    assert f"{_RFC}9989.html#section-4.7" in finding.references


@pytest.mark.parametrize(
    ("published", "expected"), [("reject", "quarantine"), ("quarantine", "none")]
)
def test_testing_requests_a_reduced_action_without_claiming_monitoring_policy(
    tmp_path: Path, published: str, expected: str
) -> None:
    finding = _policy(tmp_path, f"v=DMARC1; p={published}; t=y")
    assert "test mode t=y" in finding.title
    assert "monitoring only" not in finding.title
    assert f"requests {expected}" in finding.description


def test_unknown_author_existence_does_not_infer_np_none(tmp_path: Path) -> None:
    finding = _policy(tmp_path, "v=DMARC1; p=reject; np=none; psd=n", "error")
    assert finding.finding_type == "email.dmarc.unassessed"
    assert finding.severity == Severity.INFO
    assert "monitoring only" not in finding.title


def test_parent_monitoring_does_not_warn_for_a_protected_subdomain(tmp_path: Path) -> None:
    finding = _policy(tmp_path, "v=DMARC1; p=none; sp=reject; psd=n", "nodata")
    assert finding.severity == Severity.INFO
    assert "monitoring only" not in finding.title


@pytest.mark.parametrize(
    ("approval", "state"),
    [
        (None, "unassessed"),
        ("", "unauthorized"),
        ("v=DMARC1", "observed"),
        ("v=DMARC1; ruf=mailto:changed@other.example", "unauthorized"),
    ],
)
def test_failure_reports_use_their_own_saved_external_authorization(
    tmp_path: Path, approval: str | None, state: str
) -> None:
    record = (
        "v=DMARC1; p=reject; rua=mailto:aggregate@qureddy.test; ruf=mailto:private@external.example"
    )
    rows = [_dns(f"_dmarc.{_DOMAIN}", record)]
    if approval is not None:
        rows.append(_dns("qureddy.test._report._dmarc.external.example", approval))
    result = _scan(tmp_path, {"domain": _DOMAIN, "dns": rows})
    aggregate = _one(result, "email.dmarc.rua")
    failure = _one(result, "email.dmarc.ruf")
    assert "aggregate reporting" in aggregate.title
    assert "failure (forensic) reporting" in failure.title
    assert aggregate.finding_type == "email.dmarc.rua.observed"
    assert failure.finding_type == f"email.dmarc.ruf.{state}"
    assert f"{_RFC}9990.html#section-4" in aggregate.references
    assert f"{_RFC}9991.html#section-5" in failure.references
    assert "@" not in result.model_dump_json()
    owners = {row.id: row.dns.name for row in result.evidence if row.dns}
    assert {owners[ref] for ref in aggregate.evidence_ids} == {f"_dmarc.{_DOMAIN}"}
    assert {owners[ref] for ref in failure.evidence_ids} == set(owners.values())


@pytest.mark.parametrize(
    ("rua", "ruf"),
    [
        ("a.example", "b.example"),
        ("a.example", "a.example"),
        ("a.example", _DOMAIN),
        ("a.example,b.example", "b.example"),
    ],
)
def test_report_findings_cite_only_their_own_destinations(
    tmp_path: Path, rua: str, ruf: str
) -> None:
    """A saved approval can support both tags only if both name that destination."""
    policy = f"_dmarc.{_DOMAIN}"
    prefix = f"{_DOMAIN}._report._dmarc."
    reports = ",".join(f"mailto:reports@{host}" for host in rua.split(","))
    record = f"v=DMARC1; p=reject; psd=n; rua={reports}; ruf=mailto:private@{ruf}"
    rows = [
        _dns(policy, record),
        _dns(f"{prefix}b.example", "v=DMARC1"),
        _dns(f"{prefix}a.example", "v=DMARC1"),
        _dns("_dmarc.unrelated.example", "v=DMARC1; p=none"),
    ]
    result = _scan(tmp_path, {"domain": _DOMAIN, "dns": rows})
    owners = {row.id: row.dns.name for row in result.evidence if row.dns}
    for tag, hosts in (("rua", rua), ("ruf", ruf)):
        finding = _one(result, f"email.dmarc.{tag}")
        approvals = {prefix + h for h in hosts.split(",") if h != _DOMAIN}
        assert {owners[ref] for ref in finding.evidence_ids} == {policy} | approvals
        assert finding.finding_type == f"email.dmarc.{tag}.observed"


@pytest.mark.parametrize("author", [_DOMAIN, _SUB])
def test_reports_keep_only_relevant_tree_walks(tmp_path: Path, author: str) -> None:
    """The publisher lookup is shared. The external organization's walk belongs to ruf."""
    policy = f"_dmarc.{_DOMAIN}"
    host = "_dmarc.partner.test"
    approval = f"{_DOMAIN}._report._dmarc.partner.test"
    record = "v=DMARC1; p=reject; rua=mailto:d@qureddy.test; ruf=mailto:r@partner.test"
    rows = [
        _dns(policy, record),
        _dns("_dmarc.test", "v=DMARC1; psd=y"),
        _dns(host, "v=DMARC1; psd=n"),
        _dns(approval, "v=DMARC1"),
    ]
    shared = {policy}
    if author == _SUB:
        rows.append(_dns(f"_dmarc.{_SUB}"))
        shared.update({f"_dmarc.{_SUB}", "_dmarc.test"})
    result = _scan(tmp_path, {"domain": author, "dns": rows})
    owners = {row.id: row.dns.name for row in result.evidence if row.dns}
    aggregate = _one(result, "email.dmarc.rua")
    failure = _one(result, "email.dmarc.ruf")
    assert {owners[ref] for ref in aggregate.evidence_ids} == shared
    assert {owners[ref] for ref in failure.evidence_ids} == shared | {"_dmarc.test", host, approval}
