# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Synthetic TLS socket -> CPython imaplib -> UID and evidence checks.

A scripted peer exercises actual wire commands without an account or private mail.
"""

from __future__ import annotations

import imaplib
import socket
import ssl
from unittest.mock import Mock

import pytest

from qureddy.core.errors import TargetParseError
from qureddy.scanners.email.imap_inbox import collect_imaps
from qureddy.scanners.email.message_format import MAX_HEADER_BYTES, MAX_MESSAGE_BYTES

_ENDPOINT = "imaps://mail.example.org"
_DOMAIN = "example.org"
_USER = "inbox@example.org"
_FROM = b"From: Example <sender@example.org>\r\n\r\n"
_RAW = _FROM[:-2] + b"Subject: original\r\n\r\nraw bytes \xff\r\n"
_OTHER = b"From: other@example.org.invalid\r\n\r\n"
_LOGIN = b"OK [CAPABILITY IMAP4rev1] authenticated"
_EXAMINE = b"* 31 EXISTS\r\n$ OK [READ-ONLY] selected"
_SEARCH = b"* SEARCH 32\r\n$ OK done"
_HEADER = b"HEADER.FIELDS (FROM)"


def _literal(uid: int, data: bytes, *, header: bool = False, size: int = len(_RAW)) -> bytes:
    # Sequence 12 differs from its UID. The UID may follow the literal.
    if header:
        prefix = b"RFC822.SIZE %d BODY[%s]" % (size, _HEADER)
        trailer = b" UID %d)" % uid
    else:
        prefix = b"UID %d RFC822.SIZE %d BODY[]" % (uid, size)
        trailer = b")"
    return b"* 12 FETCH (%s<0> {%d}\r\n%s%s\r\n$ OK done" % (prefix, len(data), data, trailer)


class _Server:
    """Reply to commands in order, accepting LOGOUT at any point."""

    def __init__(self) -> None:
        self.wire = Mock()
        self.connect = Mock(return_value=self.wire)
        self.password = Mock(return_value="synthetic")
        self.greeting = b"* OK [CAPABILITY IMAP4rev1] hello\r\n"
        self.responses = [
            _LOGIN,
            _EXAMINE,
            _SEARCH,
            _literal(32, _FROM, header=True),
            _literal(32, _RAW),
        ]
        self.commands: list[bytes] = []
        self.wire.recv.side_effect = self.receive
        self.wire.sendall.side_effect = self.reply
        self.verified_name: str | None = None
        self.logout_reply = b"* BYE done"

    def receive(self, size: int) -> bytes:
        chunk, self.greeting = self.greeting[:size], self.greeting[size:]
        return chunk

    def reply(self, line: bytes) -> None:
        tag, command = line.removesuffix(b"\r\n").split(b" ", 1)
        self.commands.append(command)
        response = self.logout_reply if command == b"LOGOUT" else self.responses.pop(0)
        if response.startswith(b"*"):
            response = response.replace(b"\r\n$ ", b"\r\n" + tag + b" ")
        elif response:
            response = tag + b" " + response
        self.greeting = response + b"\r\n" if response else b""

    def collect(self) -> bytes:
        return collect_imaps(_ENDPOINT, _DOMAIN, _USER, self.password)


@pytest.fixture
def server(monkeypatch: pytest.MonkeyPatch) -> _Server:
    peer = _Server()

    def wrap(context: ssl.SSLContext, sock: Mock, *, server_hostname: str) -> Mock:
        assert context.minimum_version >= ssl.TLSVersion.TLSv1_2
        assert context.verify_mode == ssl.CERT_REQUIRED
        assert context.check_hostname
        assert context.keylog_filename is None
        peer.password.assert_not_called()
        peer.verified_name = server_hostname
        return sock

    monkeypatch.setattr(socket, "create_connection", peer.connect)
    monkeypatch.setattr(ssl.SSLContext, "wrap_socket", wrap)
    return peer


def test_examines_recent_inbox_and_only_peeks_exact_author(server: _Server) -> None:
    server.responses[2:3] = [
        b"* SEARCH 32 104 63\r\n$ OK done",
        _literal(104, _OTHER, header=True),
        _literal(63, _FROM[:-2] + _FROM, header=True),
    ]
    assert collect_imaps(_ENDPOINT, "EXAMPLE.ORG.", _USER, server.password) == _RAW
    server.connect.assert_called_once_with(("mail.example.org", 993), 5)
    assert server.verified_name == "mail.example.org"
    server.password.assert_called_once_with()
    assert server.commands == [
        b'LOGIN inbox@example.org "synthetic"',
        b"EXAMINE INBOX",
        b'UID SEARCH 12:31 UNDELETED SMALLER 4194305 FROM "@example.org"',
        b"UID FETCH 104 (UID RFC822.SIZE BODY.PEEK[HEADER.FIELDS (FROM)]<0.8193>)",
        b"UID FETCH 63 (UID RFC822.SIZE BODY.PEEK[HEADER.FIELDS (FROM)]<0.8193>)",
        b"UID FETCH 32 (UID RFC822.SIZE BODY.PEEK[HEADER.FIELDS (FROM)]<0.8193>)",
        b"UID FETCH 32 (UID RFC822.SIZE BODY.PEEK[]<0.%d>)" % (len(_RAW) + 1),
        b"LOGOUT",
    ]
    server.wire.close.assert_called_once_with()


@pytest.mark.parametrize(("host", "name"), [("[::1]", "::1"), ("192.0.2.1", "192.0.2.1")])
def test_ip_literal_and_custom_port(server: _Server, host: str, name: str) -> None:
    assert collect_imaps(f"imaps://{host}:1993", _DOMAIN, _USER, server.password) == _RAW
    assert server.verified_name == name
    server.connect.assert_called_once_with((name, 1993), 5)


@pytest.mark.parametrize(
    "endpoint",
    [
        "imap://mail.example.org",
        "imaps://",
        "imaps://user:secret@host",
        "imaps://a@host",
        "imaps://bad..host",
        "imaps://[bad]",
        "imaps://[127.0.0.1]",
        "imaps://a:0",
        "imaps://a:65536",
        "imaps://a:",
        "imaps://a/INBOX",
        "imaps://a#extra",
        "imaps://a?flag",
        "imaps://a\n",
        "imaps://a\x00",
    ],
)
def test_bad_origin_rejected_before_connecting(server: _Server, endpoint: str) -> None:
    with pytest.raises(TargetParseError) as caught:
        collect_imaps(endpoint, _DOMAIN, _USER, server.password)
    assert "secret" not in str(caught.value)
    server.connect.assert_not_called()
    server.password.assert_not_called()


@pytest.mark.parametrize(("domain", "user"), [("bad\r\n", _USER), (_DOMAIN, "a\n"), (_DOMAIN, "")])
def test_bad_account_and_sender_rejected_before_connecting(
    server: _Server, domain: str, user: str
) -> None:
    with pytest.raises(TargetParseError):
        collect_imaps(_ENDPOINT, domain, user, server.password)
    server.connect.assert_not_called()


def test_certificate_error_never_prompts(server: _Server, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        ssl.SSLContext, "wrap_socket", Mock(side_effect=ssl.SSLCertVerificationError("private"))
    )
    with pytest.raises(OSError, match="IMAPS") as caught:
        server.collect()
    assert "private" not in str(caught.value)
    server.password.assert_not_called()


@pytest.mark.parametrize(
    "greeting", [b"OK [CAPABILITY IMAP4rev1 LOGINDISABLED]", b"PREAUTH [CAPABILITY IMAP4rev1]"]
)
def test_login_requires_permission_and_fresh_session(server: _Server, greeting: bytes) -> None:
    server.greeting = b"* " + greeting + b" hello\r\n"
    with pytest.raises(OSError, match="IMAPS"):
        server.collect()
    server.password.assert_not_called()
    assert server.commands[-1] == b"LOGOUT"
    assert not any(command.startswith(b"LOGIN ") for command in server.commands)
    server.wire.close.assert_called_once_with()


def test_terminal_error_propagates_after_cleanup(server: _Server) -> None:
    server.password.side_effect = TargetParseError("missing terminal")
    with pytest.raises(TargetParseError, match="missing terminal"):
        server.collect()
    assert server.commands == [b"LOGOUT"]
    server.wire.close.assert_called_once_with()


@pytest.mark.parametrize("bad", ["", "invalid\r\n", "\x00"])
def test_unusable_password_never_sent(server: _Server, bad: str) -> None:
    server.password.return_value = bad
    with pytest.raises(TargetParseError):
        server.collect()
    assert server.commands == [b"LOGOUT"]


@pytest.mark.parametrize("failure", [0, 1, 2, 3, 4])
def test_server_diagnostic_never_echoed_and_login_never_retried(
    server: _Server,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    failure: int,
) -> None:
    monkeypatch.setattr(imaplib, "Debug", 5)
    server.responses[failure] = b"NO synthetic private mail"
    with pytest.raises(OSError, match="IMAPS") as caught:
        server.collect()
    assert "synthetic" not in str(caught.value)
    assert "private" not in str(caught.value)
    assert caught.value.__context__ is None
    assert capsys.readouterr() == ("", "")
    assert sum(line.startswith(b"LOGIN ") for line in server.commands) == 1
    server.wire.close.assert_called_once_with()


@pytest.mark.parametrize(
    "answer", [b"", b"0", b"32:33", b"4294967296", b"1 1", b"1 BAD", b"1 " * 21]
)
def test_invalid_or_empty_search_never_fetches(server: _Server, answer: bytes) -> None:
    server.responses[2] = b"* SEARCH " + answer + b"\r\n$ OK done"
    with pytest.raises(OSError, match="IMAPS"):
        server.collect()
    assert len(server.commands) == 4
    assert server.commands[-1] == b"LOGOUT"


def test_empty_inbox_stops_before_search(server: _Server) -> None:
    server.responses[1] = _EXAMINE.replace(b"31", b"0")
    with pytest.raises(OSError, match="IMAPS"):
        server.collect()
    assert server.commands[-2:] == [b"EXAMINE INBOX", b"LOGOUT"]


def test_largest_permitted_message_is_preserved(server: _Server) -> None:
    raw = _RAW.ljust(MAX_MESSAGE_BYTES, b"x")
    server.responses[3:] = [
        _literal(32, _FROM, header=True, size=len(raw)),
        _literal(32, raw, size=len(raw)),
    ]
    assert server.collect() == raw


def test_unusable_full_headers_do_not_hide_an_older_original(server: _Server) -> None:
    """A matching From section can fit even when the full header block cannot."""
    raw = _FROM[:-2] + b"Subject: " + b"x" * MAX_HEADER_BYTES + b"\r\n\r\n"
    server.responses[2:] = [
        b"* SEARCH 1 2\r\n$ OK done",
        _literal(2, _FROM, header=True, size=len(raw)),
        _literal(2, raw, size=len(raw)),
        _literal(1, _FROM, header=True),
        _literal(1, _RAW),
    ]
    assert server.collect() == _RAW
    assert not server.responses


@pytest.mark.parametrize("size", [0, MAX_MESSAGE_BYTES + 1])
def test_size_checked_before_requesting_original(server: _Server, size: int) -> None:
    server.responses[3] = _literal(32, _FROM, header=True, size=size)
    with pytest.raises(OSError, match="IMAPS"):
        server.collect()
    assert len(server.commands) == 5


@pytest.mark.parametrize(
    "bad",
    [
        _literal(12, _RAW),
        _literal(32, _RAW[:-1]),
        _literal(32, _RAW + b"x"),
        _literal(32, _RAW.replace(b"example", b"another")),
        _literal(32, _RAW).replace(b")\r\n", b"error\r\n"),
        _literal(32, _RAW).replace(b"BODY[]", b"BODY[HEADER]"),
        _literal(32, _RAW).replace(b"<0>", b"<1>"),
        _literal(32, _RAW).replace(b"UID 32", b"UID 32 UID 12"),
        b"* 12 FETCH (UID 32 BODY[]<0> {4194305}\r\n",
        b"OK vanished",
    ],
)
def test_rechecks_identity_section_and_completeness(server: _Server, bad: bytes) -> None:
    """An inconsistent FETCH must stop the search even if another message is available."""
    server.responses[2] = b"* SEARCH 31 32\r\n$ OK done"
    server.responses[4] = bad
    server.responses.extend([_literal(31, _FROM, header=True), _literal(31, _RAW)])
    with pytest.raises(OSError, match="IMAPS"):
        server.collect()
    assert not any(command.startswith(b"UID FETCH 31 ") for command in server.commands)
    server.wire.close.assert_called_once_with()


def test_logout_failure_falls_back_to_shutdown(server: _Server) -> None:
    server.logout_reply = b""
    with pytest.raises(OSError, match="IMAPS"):
        server.collect()
    server.wire.close.assert_called_once_with()


def test_excessive_unsolicited_responses_disconnect_before_login(server: _Server) -> None:
    server.greeting = b"* OK hello\r\n"
    server.responses.insert(0, (b"* OK " + b"x" * 64000 + b"\r\n") * 10)
    with pytest.raises(OSError, match="IMAPS"):
        server.collect()
    server.password.assert_not_called()
    server.wire.close.assert_called_once_with()


def test_oversized_from_section_never_fetches_body(server: _Server) -> None:
    server.responses[3] = _literal(32, _FROM.ljust(8193), header=True, size=9000)
    with pytest.raises(OSError, match="IMAPS"):
        server.collect()
    assert server.commands[-1] == b"LOGOUT"
    assert not any(b"BODY.PEEK[]" in command for command in server.commands)
