# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Message selectors → mocked TXT responses → per-message key cache and provenance.

The lab captures exercise real key parsing. Synthetic replies cover absent,
ambiguous and malformed publications without contacting a DNS server.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import dns.message
import dns.resolver
import pytest

from qureddy.core.dns import DNSRecord
from qureddy.scanners.email.saved_key import read_key
from qureddy.scanners.email.signing_dns import SigningDNS

_FIXTURES = Path(__file__).parent / "fixtures/email"
_OWNER = "delivery._domainkey.qureddy.test"
_LOOKUP = "qureddy.scanners.email.signing_dns.resolve_txt"
_ED_KEY = "v=DKIM1; k=ed25519; p=RVC7xMNU7ThWtIAnA9k5KTXq0QWG4NVezPlYdZlqHY8="


@pytest.fixture(autouse=True)
def _isolate_user_dns(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Mock system answers independently of any locally configured lab resolver."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))


def _answer(owner: str, *values: str) -> DNSRecord:
    return DNSRecord.model_validate(
        {
            "name": owner,
            "rrtype": "TXT",
            "source": "fixture",
            "observed_at": "2026-12-24T21:53:53Z",
            "values": values,
        }
    )


@pytest.mark.parametrize("selector", ["delivery", "arc"])
def test_selector_uses_one_absolute_query_and_the_shared_key_parser(selector: str) -> None:
    """Join TXT segments only within the one answer for this exact owner."""
    path = _FIXTURES / f"{selector}-key.txt"
    saved = read_key(path)
    owner = saved.key.owner
    reply = dns.message.from_text(path.read_text(encoding="ascii"))
    source = SigningDNS()
    with patch.object(
        dns.resolver, "resolve", return_value=SimpleNamespace(rrset=reply.answer[0])
    ) as query:
        assert source.keys((owner, owner)) == {owner: saved}
        assert source.keys((owner,)) == {owner: saved}
    query.assert_called_once_with(f"{owner}.", "TXT", search=False, lifetime=1.5)
    (record,) = source.records
    assert record.name == owner
    assert record.dnssec == "indeterminate"
    assert record.ttl == reply.answer[0].ttl
    assert not source.failures


@pytest.mark.parametrize(
    ("error", "reason"),
    [
        (dns.resolver.NXDOMAIN, "no_key"),
        (dns.resolver.NoAnswer, "no_key"),
        (dns.resolver.LifetimeTimeout, "temporary_error"),
    ],
)
def test_failures_are_cached_across_verification_steps(error: type[Exception], reason: str) -> None:
    source = SigningDNS()
    with patch.object(dns.resolver, "resolve", side_effect=error) as query:
        assert source.keys((_OWNER,)) == {}
        assert source.keys((_OWNER,)) == {}
    query.assert_called_once()
    assert source.failures == {_OWNER: reason}
    assert len(source.records) == 1


@pytest.mark.parametrize(
    ("values", "reason"),
    [
        (("v=DKIM1; p=   ;",), "revoked"),
        (("k=ed25519; p=",), "revoked"),
        (("v=DKIM1; k=rsa",), "no_key"),
        (("v=DKIM2; p=",), "no_key"),
        (("p=;p=",), "no_key"),
        ((_ED_KEY + "; ext!=invalid",), "no_key"),
        (("v=DKIM1; k=rsa; p=AAAA",), "no_key"),
        (("v=DKIM1; k=ed25519; p=AAAA",), "no_key"),
        (("p=non-ascii-ü",), "no_key"),
        ((_ED_KEY + "; s=tlsrpt",), "no_key"),
        ((_ED_KEY, "p="), "no_key"),
    ],
)
def test_unusable_key_never_escapes_the_lookup(values: tuple[str, ...], reason: str) -> None:
    source = SigningDNS()
    record = _answer(_OWNER, *values)
    with patch(_LOOKUP, return_value=record):
        assert not source.keys((_OWNER,))
    assert source.failures == {_OWNER: reason}
    assert source.records == (record,)


@pytest.mark.parametrize("changes", [{"name": "different.test"}, {"rrtype": "MX"}])
def test_a_different_question_cannot_supply_the_key(changes: dict[str, str]) -> None:
    record = _answer(_OWNER, _ED_KEY).model_copy(update=changes)
    source = SigningDNS()
    with patch(_LOOKUP, return_value=record):
        assert not source.keys((_OWNER,))
    assert source.failures == {_OWNER: "no_key"}
    assert not source.records


def test_key_failures_do_not_carry_over_to_another_message() -> None:
    """Reject reported bogus data and obtain a fresh answer for the next message."""
    valid = _answer(_OWNER, _ED_KEY)
    bogus = valid.model_copy(update={"dnssec": "bogus"})
    first = SigningDNS()
    second = SigningDNS()
    with patch(_LOOKUP, side_effect=[bogus, valid]):
        assert not first.keys((_OWNER,))
        assert _OWNER in second.keys((_OWNER,))
    assert first.failures == {_OWNER: "temporary_error"}
    assert not second.failures


def _mixed_answer(owner: str) -> DNSRecord:
    return _answer(owner, "p=" if owner == _OWNER else _ED_KEY)


def test_one_message_budget_includes_failures_and_is_shared_between_calls() -> None:
    owners = tuple(f"s{index}._domainkey.qureddy.test" for index in range(8))
    query = Mock(side_effect=_mixed_answer)
    source = SigningDNS()
    with patch(_LOOKUP, query):
        source.keys((_OWNER, *owners[:4]))
        keys = source.keys(owners)
        assert source.keys((owners[0],)) == {owners[0]: keys[owners[0]]}
    assert tuple(keys) == owners[:-1]
    assert keys[owners[0]].key.algorithm == "Ed25519"
    assert query.call_count == 8
    assert tuple(record.name for record in source.records) == (_OWNER, *owners[:-1])
    assert source.failures == {_OWNER: "revoked", owners[-1]: "unchecked"}


def test_no_guesses_or_queries_for_unusable_names() -> None:
    source = SigningDNS()
    owners = ("qureddy.test", "._domainkey.qureddy.test", "a" * 64 + "._domainkey.test")
    with patch(_LOOKUP) as query:
        assert not source.keys(())
        assert not source.keys(owners)
    query.assert_not_called()
    assert not source.records
    assert source.failures == dict.fromkeys(owners, "unchecked")
