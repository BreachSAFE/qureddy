# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Loopback TXT answers → effective publisher requests → attributed score bounds (#1670).

A child of the configured zone isolates the four TXT controls. A live SERVFAIL
at the author can leave SPF and inherited DMARC unresolved for different reasons.
"""

from __future__ import annotations

import asyncio
import json
import socket
from datetime import UTC, datetime
from typing import TYPE_CHECKING

import dns.flags
import dns.message
import dns.rcode
import dns.rrset
import pytest

from qureddy.core.email import EmailReceipt
from qureddy.core.email_score import EmailScore
from qureddy.core.models import ScanResult
from qureddy.scanners.email.publisher import published_policy
from qureddy.scanners.email.report import _build_report

if TYPE_CHECKING:
    from pathlib import Path

_AUTHOR = "news.policy.test"
_PARENT = "_dmarc.policy.test"
_SPF = "v=spf1 -all"


async def _serve(server: socket.socket, records: dict[str, str]) -> None:
    """Serve a private authority. Unknown TXT owners return NOERROR without data."""
    loop = asyncio.get_running_loop()
    while True:
        packet, peer = await loop.sock_recvfrom(server, 4096)
        query = dns.message.from_wire(packet)
        (question,) = query.question
        owner = question.name.to_text(omit_final_dot=True)
        reply = dns.message.make_response(query)
        reply.flags |= dns.flags.AA
        value = records.get(owner)
        if value == "SERVFAIL":
            reply.set_rcode(dns.rcode.SERVFAIL)
        elif value == "ALIAS_NXDOMAIN":
            target = "absent.policy.test."
            reply.answer.append(dns.rrset.from_text(question.name, 30, "IN", "CNAME", target))
            reply.set_rcode(dns.rcode.NXDOMAIN)
        elif value:
            reply.answer.append(dns.rrset.from_text(question.name, 30, "IN", "TXT", f'"{value}"'))
        await loop.sock_sendto(server, reply.to_wire(), peer)


def _compare_policy() -> ScanResult:
    """Preserve the exact capture times and IDs across live and reversed receipt paths."""
    started = datetime.now(UTC)
    target, receipt = published_policy(_AUTHOR)
    live = _build_report(target, receipt, started, resolved=True)
    reversed_rows = EmailReceipt(domain=_AUTHOR, dns=receipt.dns[::-1])
    imported = EmailReceipt.model_validate_json(reversed_rows.model_dump_json())
    replay = _build_report(target, imported, started)
    assert replay.summary.quscore == live.summary.quscore
    assert replay.findings == live.findings
    return ScanResult.model_validate_json(live.model_dump_json())


async def _scan(root: Path, spf: str, dmarc: str, *, inherited: bool) -> ScanResult:
    """Use real DNS lookups and forbid fallback to a system resolver via the .test zone."""
    records = {
        _AUTHOR: spf,
        _PARENT if inherited else f"_dmarc.{_AUTHOR}": f"v=DMARC1; psd=n; {dmarc}",
        f"_mta-sts.{_AUTHOR}": "v=STSv1; id=one",
        f"_smtp._tls.{_AUTHOR}": "v=TLSRPTv1; rua=mailto:tls@policy.test",
    }
    return await _query_authority(root, records)


async def _query_authority(root: Path, records: dict[str, str]) -> ScanResult:
    """Query the local authority and replay the same DNS evidence in reverse order."""
    with socket.socket(type=socket.SOCK_DGRAM) as server:
        server.bind(("127.0.0.1", 0))
        server.setblocking(False)
        config = root / "qureddy" / "test-dns.json"
        config.parent.mkdir()
        config.write_text(json.dumps({"policy.test": server.getsockname()[1]}))
        async with asyncio.TaskGroup() as group:
            authority = group.create_task(_serve(server, records))
            try:
                result = await asyncio.to_thread(_compare_policy)
            finally:
                authority.cancel()
    return result


@pytest.mark.parametrize(
    ("spf", "dmarc", "points", "rating", "gap"),
    [
        (_SPF, "reject", 625, "C", None),
        ("", "reject", 525, "D", None),
        ("SERVFAIL", "reject", 525, None, "email.spf.unassessed"),
        ("v=spf1 redirect=_spf.policy.test", "reject", 525, None, "email.spf.delegated"),
        (_SPF, "quarantine", 575, "D", None),
        (_SPF, "reject; t=y", 575, "D", None),
    ],
)
def test_direct_policy_grade(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    spf: str,
    dmarc: str,
    points: int,
    rating: str | None,
    gap: str | None,
) -> None:
    """A failed or delegated fallback cannot get the letter of a measured zero."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    result = asyncio.run(_scan(tmp_path, spf, f"p={dmarc}", inherited=False))
    score = result.summary.quscore
    assert isinstance(score, EmailScore)
    assert (score.score, score.rating) == (points, rating)
    assert score.policy_gaps == ((gap,) if gap else ())
    if gap:
        assert score.status == "provisional"
        assert "100 points unresolved" in score.limitation
    if not spf:
        assert any(f.finding_type == "email.spf.missing" for f in result.findings)


@pytest.mark.parametrize(
    ("tags", "choices", "points", "pending"),
    [
        ("sp=reject; np=quarantine", ("reject", "quarantine"), 475, 150),
        ("sp=reject; np=quarantine; t=y", ("quarantine", "none"), 375, 200),
        ("sp=quarantine; np=none; t=y", None, 375, 100),
    ],
)
def test_inherited_policy_retains_failed_author_question(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    tags: str,
    choices: tuple[str, str] | None,
    points: int,
    pending: int,
) -> None:
    """Keep the parent as the factor source and the failed lookup as supporting evidence."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    result = asyncio.run(_scan(tmp_path, "SERVFAIL", f"p=none; {tags}", inherited=True))
    score = result.summary.quscore
    assert isinstance(score, EmailScore)
    assert (score.score, score.status, score.rating) == (points, "provisional", None)
    assert score.dmarc_alternatives == choices
    expected = ("email.dmarc.unassessed",) if choices else ()
    assert score.policy_gaps == (*expected, "email.spf.unassessed")
    assert f"{pending} points unresolved" in score.limitation
    (finding,) = (f for f in result.findings if f.rule_id == "email.dmarc")
    assert finding.dmarc_request == (None if choices else "none")
    sources = {row.id: row.dns for row in result.evidence if row.dns}
    trace = [(sources[ref].name, sources[ref].status) for ref in finding.evidence_ids]
    assert trace == [(_PARENT, "answer"), (f"_dmarc.{_AUTHOR}", "nodata"), (_AUTHOR, "error")]
    for factor in score.factors:
        if factor.factor.startswith("DMARC"):
            assert factor.source == finding.evidence_ids[0]


def test_author_alias_survives_terminal_nxdomain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RFC 8020 §2 denies the alias target. The existing author inherits sp, never np."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    tags = "p=none; sp=reject; np=quarantine"
    result = asyncio.run(_scan(tmp_path, "ALIAS_NXDOMAIN", tags, inherited=True))
    (finding,) = (f for f in result.findings if f.rule_id == "email.dmarc")
    assert finding.dmarc_request == "reject"
    (author,) = (e.dns for e in result.evidence if e.dns and e.dns.name == _AUTHOR)
    assert author.status == "nxdomain"
    assert author.alias_target_missing


@pytest.mark.parametrize("spf", ["SERVFAIL", ""])
def test_policy_scope_within_one_rating_band(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, spf: str
) -> None:
    """An unanswered question and confirmed absence can have the same subtotal (#1665)."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    records = {
        _AUTHOR: spf,
        f"_dmarc.{_AUTHOR}": "v=DMARC1; p=none; psd=n",
        f"_mta-sts.{_AUTHOR}": "v=STSv1; id=one",
    }
    result = asyncio.run(_query_authority(tmp_path, records))
    score = result.summary.quscore
    assert isinstance(score, EmailScore)
    assert (score.scope, score.score, score.transport) == ("policy", 325, "unreported")
    assert score.smtp_tls_points is None
    fields = result.summary.quscore_metadata()
    if spf == "SERVFAIL":
        assert (score.rating, score.status) == (None, "provisional")
        assert "325 to 425" in score.limitation
        assert "quscore_rating" not in fields
    else:
        assert fields["quscore_rating"] == "F"
        assert not score.policy_gaps
    assert "SMTP" in score.limitation
