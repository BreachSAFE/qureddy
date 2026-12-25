# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Synthetic MailHog v2 responses -> exact raw message or a sanitized failure.

Both connection factories are replaced before every test. No inbox is contacted.
"""

from __future__ import annotations

import json
import ssl
from http.client import IncompleteRead
from pathlib import Path
from typing import TYPE_CHECKING
from unittest.mock import MagicMock, patch

import pytest

from qureddy.core.errors import TargetParseError
from qureddy.scanners.email import mailhog
from qureddy.scanners.email.message_format import MAX_MESSAGE_BYTES

if TYPE_CHECKING:
    from collections.abc import Iterator

_LOCAL = "http://127.0.0.1:8025"
_DOMAIN = "sender.test"
_MESSAGE = "From: lab@sender.test\r\nSubject: Test\r\n\r\nprivate body"
_TIME = "2026-01-01T00:00:00Z"
type _Origins = tuple[MagicMock, MagicMock]


@pytest.fixture(autouse=True)
def origins() -> Iterator[_Origins]:
    """No socket or live SMTP collection belongs in this test."""
    with (
        patch.object(mailhog, "HTTPConnection") as http,
        patch.object(mailhog, "HTTPSConnection") as https,
    ):
        yield http, https


def _item(
    message: str = _MESSAGE, *, sender: str = _DOMAIN, created: str = _TIME
) -> dict[str, object]:
    return {
        "From": {"Mailbox": "lab", "Domain": sender},
        "Created": created,
        "Raw": {"From": f"lab@{sender}", "Data": message},
    }


def _reply(factory: MagicMock, items: list[object]) -> MagicMock:
    response: MagicMock = factory.return_value.getresponse.return_value.__enter__.return_value
    response.status = 200
    response.read.return_value = json.dumps({"items": items}).encode()
    return response


def test_signed_fixture_keeps_original_folding_and_line_endings(origins: _Origins) -> None:
    raw = (Path(__file__).parent / "fixtures/email/delivery.eml").read_bytes()
    _reply(origins[0], [_item(raw.decode(), sender="qureddy.test")])
    assert mailhog.collect_mailhog(_LOCAL, "qureddy.test") == raw


@pytest.mark.parametrize("port", [8025, 18025])
def test_only_one_bounded_sender_search_preserves_utf8_and_crlf(
    origins: _Origins, port: int
) -> None:
    http, https = origins
    raw = "From: 日本@sender.test\r\nContent-Transfer-Encoding: 8bit\r\n\r\ncafé\r\n"
    response = _reply(http, [_item(raw, sender="SENDER.TEST")])
    observed = mailhog.collect_mailhog(f"http://127.0.0.1:{port}", "SENDER.TEST")
    assert observed == raw.encode()
    http.assert_called_once_with("127.0.0.1", port, timeout=5)
    https.assert_not_called()
    http.return_value.request.assert_called_once_with(
        "GET", "/api/v2/search?kind=from&query=%40sender.test&start=0&limit=20"
    )
    response.read.assert_called_once_with(8 * 1024 * 1024 + 1)
    http.return_value.close.assert_called_once()


@pytest.mark.parametrize(
    ("authority", "host", "port"),
    [
        ("inbox.test", "inbox.test", 443),
        ("inbox.test:8443", "inbox.test", 8443),
        ("[::1]", "::1", 443),
    ],
)
def test_https_verifies_hostname_and_certificate(
    origins: _Origins, authority: str, host: str, port: int
) -> None:
    http, https = origins
    _reply(https, [_item()])
    assert mailhog.collect_mailhog(f"https://{authority}", _DOMAIN) == _MESSAGE.encode()
    http.assert_not_called()
    assert https.call_args.args == (host, port)
    context = https.call_args.kwargs["context"]
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname
    assert https.call_args.kwargs["timeout"] == 5


@pytest.mark.parametrize(
    "origin",
    [
        "http://127.0.0.1",
        "http://localhost:8025",
        "http://inbox.test:8025",
        "http://127.0.0.1.test:8025",
        "https://inbox.test/",
        "https://inbox.test/private",
        "https://inbox.test?private",
        "https://inbox.test#private",
        "https://private@inbox.test",
        "https://[invalid]:8025",
        "https://[dead]:8025",
        "https://-invalid.test",
        "https://inbox.test:0",
        "https://inbox.test:65536",
        "https://inbox.test:\n",
        "ftp://inbox.test",
    ],
)
def test_invalid_origin_does_not_connect_or_echo_parameters(origins: _Origins, origin: str) -> None:
    with pytest.raises(TargetParseError, match="MailHog") as error:
        mailhog.collect_mailhog(origin, _DOMAIN)
    assert "private" not in str(error.value)
    for factory in origins:
        factory.assert_not_called()


def test_bad_sender_domain_cannot_broaden_the_search(origins: _Origins) -> None:
    with pytest.raises(TargetParseError, match="domain"):
        mailhog.collect_mailhog(_LOCAL, "sender.test&limit=100")
    for factory in origins:
        factory.assert_not_called()


def test_newest_exact_match_uses_inbox_time_not_item_order_or_header_date(
    origins: _Origins,
) -> None:
    newest = _MESSAGE + " newest"
    _reply(
        origins[0],
        [
            _item("Date: Fri, 01 Jan 2027 00:00:00 +0000\r\n" + _MESSAGE),
            _item(newest, created="2026-01-01T00:00:00.123456789Z"),
            _item(created="2026-01-01T02:00:00.123456788+02:00"),
            _item(sender="sender.test.other", created="2026-02-01T00:00:00Z"),
            _item("From: lab@other.test\r\n\r\nbody", created="2026-03-01T00:00:00Z"),
        ],
    )
    assert mailhog.collect_mailhog(_LOCAL, _DOMAIN) == newest.encode()


@pytest.mark.parametrize(
    "items",
    [
        [],
        [{"From": {"Domain": _DOMAIN}, "Created": _TIME, "Content": {"Body": _MESSAGE}}],
        [_item(sender="sub.sender.test")],
        [_item(sender="sender.test.other")],
        [_item("From: lab@sender.test.other\r\n\r\nprivate body")],
        [_item("From: lab@sender.test\r\n" + _MESSAGE)],
        [_item("Subject: no author\r\n\r\nprivate body")],
        [_item(created="2026-01-01T00:00:00")],
        [_item(_MESSAGE + "\ufffd")],
        [_item(_MESSAGE + chr(0xDFFF))],
        [None],
    ],
)
def test_missing_or_unusable_original_never_returns_rebuilt_mail(
    origins: _Origins, items: list[object], capsys: pytest.CaptureFixture[str]
) -> None:
    _reply(origins[0], items)
    with pytest.raises(OSError, match="No matching original") as error:
        mailhog.collect_mailhog(_LOCAL, _DOMAIN)
    assert "private" not in str(error.value)
    assert capsys.readouterr() == ("", "")


def test_bound_original_message_and_search_page_independently(origins: _Origins) -> None:
    boundary = _MESSAGE.ljust(MAX_MESSAGE_BYTES, "x")
    _reply(origins[0], [_item(boundary)])
    assert len(mailhog.collect_mailhog(_LOCAL, _DOMAIN)) == MAX_MESSAGE_BYTES
    _reply(origins[0], [_item(boundary + "x")])
    with pytest.raises(OSError, match="No matching original"):
        mailhog.collect_mailhog(_LOCAL, _DOMAIN)
    _reply(origins[0], [_item()] * 21)
    with pytest.raises(OSError, match="unavailable"):
        mailhog.collect_mailhog(_LOCAL, _DOMAIN)


@pytest.mark.parametrize("status", [302, 401, 500])
def test_no_redirect_following_or_error_body_reads(origins: _Origins, status: int) -> None:
    http, https = origins
    response = _reply(http, [_item()])
    response.status = status
    with pytest.raises(OSError, match="unavailable"):
        mailhog.collect_mailhog(_LOCAL, _DOMAIN)
    http.return_value.request.assert_called_once()
    response.read.assert_not_called()
    http.return_value.close.assert_called_once()
    https.assert_not_called()


@pytest.mark.parametrize(
    "error", [TimeoutError("private network detail"), IncompleteRead(b"private body")]
)
def test_network_errors_are_sanitized_and_connections_close(
    origins: _Origins, error: Exception
) -> None:
    http, _ = origins
    _reply(http, [_item()]).read.side_effect = error
    with pytest.raises(OSError, match="unavailable") as caught:
        mailhog.collect_mailhog(_LOCAL, _DOMAIN)
    assert "private" not in str(caught.value)
    assert caught.value.__suppress_context__
    http.return_value.close.assert_called_once()


def test_malformed_or_oversized_response_never_exposes_mail(origins: _Origins) -> None:
    response = _reply(origins[0], [_item()])
    for content in (b"private body", b'{"items":null}', b"x" * (8 * 1024 * 1024 + 1)):
        response.read.return_value = content
        with pytest.raises(OSError, match="unavailable") as error:
            mailhog.collect_mailhog(_LOCAL, _DOMAIN)
        assert "private" not in str(error.value)
