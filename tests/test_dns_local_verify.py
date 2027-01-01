# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Ephemeral signed DNS messages → wire round trip → operator-pinned verification."""

from __future__ import annotations

import time
from unittest.mock import patch

import dns.flags
import dns.message
import dns.name
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import dns.rrset
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from qureddy.scanners.common.dns_query import resolve_record
from qureddy.scanners.common.dns_resolver import LoopbackResolver
from qureddy.scanners.common.dns_verify import verify_local_answer
from tests._dns_optout import CHILD, signed_responder

_ZONE = dns.name.from_text("lab.test.")
_NAME = dns.name.from_text("_dmarc.lab.test.")
_TXT = '"v=DMARC1; p=reject"'
pytestmark = pytest.mark.filterwarnings(
    "ignore:DSA is deprecated and support will be removed:"
    r"cryptography.utils.CryptographyDeprecationWarning:dns\.dnssecalgs\.dsa$"
)


def _signed(
    *, name: str = "_dmarc.lab.test.", signer: dns.name.Name = _ZONE, offset: int = 0
) -> tuple[dns.rrset.RRset, dns.rrset.RRset, str]:
    """Generate a fresh key in memory. Never put its private bytes in fixtures or output."""
    from dns import dnssec  # noqa: PLC0415 -- load the optional signing backend only here

    private = Ed25519PrivateKey.generate()
    key = dnssec.make_dnskey(private.public_key(), dnssec.ED25519)
    rows = dns.rrset.from_text(name, 60, "IN", "TXT", _TXT)
    now = int(time.time()) + offset
    signed = dnssec.sign(rows, private, signer, key, inception=now - 300, expiration=now + 300)
    return rows, dns.rrset.from_rdata(_NAME, 60, signed), key.to_text()


def _answer(*rows: dns.rrset.RRset, owner: dns.name.Name = _NAME) -> dns.resolver.Answer:
    """AD is deliberately set even on invalid replies. Its value cannot establish trust."""
    response = dns.message.make_response(dns.message.make_query(owner, "TXT"))
    response.flags |= dns.flags.AD
    response.answer.extend(rows)
    parsed = dns.message.from_wire(response.to_wire())
    assert isinstance(parsed, dns.message.QueryMessage)
    return dns.resolver.Answer(owner, dns.rdatatype.TXT, dns.rdataclass.IN, parsed)


def test_only_pinned_zone_key_can_authenticate_the_rrset() -> None:
    """An unsigned key from the reply cannot substitute for the local trust anchor."""
    rows, signature, key = _signed()
    _, _, other = _signed()
    answer = _answer(rows, signature, dns.rrset.from_text(_ZONE, 60, "IN", "DNSKEY", key))
    assert verify_local_answer(answer, zone="lab.test", dnskey=other) == "bogus"
    assert verify_local_answer(answer, zone="lab.test", dnskey="256 3 15 AA==") == "indeterminate"
    answer.response.flags &= ~dns.flags.AD
    assert verify_local_answer(answer, zone="LAB.TEST", dnskey=key) == "secure"


@pytest.mark.parametrize("offset", [-3600, 3600])
def test_signature_must_be_current(offset: int) -> None:
    rows, signature, key = _signed(offset=offset)
    answer = _answer(rows, signature)
    assert verify_local_answer(answer, zone="lab.test", dnskey=key) == "bogus"


@pytest.mark.parametrize("change", ["content", "owner", "signer", "unsigned"])
def test_unverified_positive_answers_are_bogus(change: str) -> None:
    signer = dns.name.from_text("other.test.") if change == "signer" else _ZONE
    rows, signature, key = _signed(signer=signer)
    if change == "content":
        rows = dns.rrset.from_text(_NAME, 60, "IN", "TXT", '"v=DMARC1; p=none"')
    if change == "owner":
        signature.name = dns.name.from_text("unrelated.lab.test.")
    answer = _answer(rows) if change == "unsigned" else _answer(rows, signature)
    assert verify_local_answer(answer, zone="lab.test", dnskey=key) == "bogus"


def test_negative_and_unrelated_questions_remain_indeterminate() -> None:
    rows, signature, key = _signed()
    assert verify_local_answer(_answer(), zone="lab.test", dnskey=key) == "indeterminate"
    answer = _answer(rows, signature)
    assert verify_local_answer(answer, zone="other.test", dnskey=key) == "indeterminate"
    answer.response.flags |= dns.flags.TC
    assert verify_local_answer(answer, zone="lab.test", dnskey=key) == "indeterminate"
    answer.response.flags &= ~dns.flags.TC
    answer.rdtype = dns.rdatatype.MX
    assert verify_local_answer(answer, zone="lab.test", dnskey=key) == "indeterminate"
    answer.rdtype = dns.rdatatype.TXT
    answer.rdclass = dns.rdataclass.CH
    assert verify_local_answer(answer, zone="lab.test", dnskey=key) == "indeterminate"


def test_alias_requires_its_own_authentication() -> None:
    rows, signature, key = _signed()
    alias = dns.name.from_text("alias.lab.test.")
    cname = dns.rrset.from_text(alias, 60, "IN", "CNAME", _NAME.to_text())
    answer = _answer(cname, rows, signature, owner=alias)
    assert verify_local_answer(answer, zone="lab.test", dnskey=key) == "indeterminate"


def test_wildcard_requires_closest_encloser_proof() -> None:
    _, signature, key = _signed(name="*.lab.test.")
    rows = dns.rrset.from_text(_NAME, 60, "IN", "TXT", _TXT)
    answer = _answer(rows, signature)
    assert verify_local_answer(answer, zone="lab.test", dnskey=key) == "indeterminate"


@pytest.mark.parametrize("case", ["valid", "wrong-span-signature", "untrusted-key", "no-optout"])
def test_signed_denial_is_bound_to_its_parent_and_transaction(case: str) -> None:
    """Replay DNS messages in memory. Only a verified denial can mark the child insecure."""
    questions: list[str] = []
    reply = signed_responder(case, questions)
    local = LoopbackResolver(None, {"port": 853, "validator_name": "resolver.example"})

    def exchange(request: dns.message.Message, host: str, **kwargs: object) -> dns.message.Message:
        assert (host, kwargs["server_hostname"]) == ("127.0.0.1", "resolver.example")
        return dns.message.from_wire(reply(request).to_wire())

    with patch("dns.query.tls", side_effect=exchange):
        first = resolve_record(CHILD, "TXT", local)
        cached = resolve_record(CHILD, "TXT", local)
    assert first.status == cached.status == "answer"
    assert first.dnssec == cached.dnssec == ("insecure" if case == "valid" else "indeterminate")
    assert first.optout_span == cached.optout_span == (CHILD if case == "valid" else None)
    assert questions.count("example. IN DNSKEY") == (0 if case == "no-optout" else 1)
    assert first.ds_queries == (CHILD,)
    assert cached.denial_attempts == 0
