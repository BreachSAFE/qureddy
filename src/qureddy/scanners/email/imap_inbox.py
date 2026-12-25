# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Read one original from a dedicated customer test inbox.

Explicit origin -> verified implicit TLS -> single LOGIN -> EXAMINE INBOX
Recent messages -> UID SEARCH -> From and size -> original bytes -> author check
Malformed responses or unavailable originals -> sanitized error and disconnect
"""

from __future__ import annotations

import imaplib
import re
import ssl
from collections.abc import Callable

from qureddy.core.errors import TargetParseError
from qureddy.core.target_models import HOSTNAME_PATTERN, MAX_PORT, MIN_PORT, is_ip_literal
from qureddy.scanners.email.eml import dns_name, message_author_domain
from qureddy.scanners.email.message_format import MAX_MESSAGE_BYTES

_ORIGIN = re.compile(r"imaps://([a-zA-Z0-9.-]+|\[[0-9a-fA-F:.]+\])(?::([0-9]{1,5}))?")
_INVALID_ORIGIN = "Expected imaps://host or imaps://host:port"
_DEFAULT_PORT = 993
_TIMEOUT_SECONDS = 5
_WINDOW = 20
_MAX_FROM_SECTION = 8192
_MAX_NUMBER = (1 << 32) - 1
_FROM_SECTION = "HEADER.FIELDS (FROM)"
_LITERAL = re.compile(
    rb'[1-9]\d{0,9} \(([A-Z0-9. ]*)BODY\[(HEADER\.FIELDS \((?:FROM|"FROM")\))?\]<0> \{(\d{1,10})\}',
    re.IGNORECASE,
)
_FAILURES = (imaplib.IMAP4.error, OSError, ValueError, OverflowError, IndexError, EOFError)


class _Inbox(imaplib.IMAP4_SSL):
    """Constrain IMAP literals before imaplib starts buffering them."""

    literal_limit = 0
    _control_budget = 512 * 1024

    def open(
        self, host: str = "", port: int | None = _DEFAULT_PORT, timeout: float | None = None
    ) -> None:
        """Disable process-wide IMAP debugging before reading even the greeting."""
        self.debug = 0
        super().open(host, port, timeout)

    def _log(self, _line: str) -> None:
        """CPython 3.15 retains LOGIN in its command history even at debug level zero."""

    def read(self, size: int) -> bytes:
        """Permit a single bounded literal only during a requested FETCH."""
        if not 0 < size <= self.literal_limit:
            raise ValueError("unexpected IMAP literal")
        self.literal_limit = 0
        return super().read(size)

    def readline(self) -> bytes:
        """Limit accumulated unsolicited responses and non-literal protocol data."""
        line = super().readline()
        self._control_budget -= len(line)
        if self._control_budget < 0:
            raise ValueError("excessive IMAP response")
        return line


def _origin(endpoint: str) -> tuple[str, int]:
    """Reject userinfo, paths and ambiguous host syntax before prompting."""
    match = _ORIGIN.fullmatch(endpoint)
    if not match:
        raise TargetParseError(_INVALID_ORIGIN)
    host, port_text = match.groups()
    port = int(port_text) if port_text else _DEFAULT_PORT
    if not MIN_PORT <= port <= MAX_PORT:
        raise TargetParseError(_INVALID_ORIGIN)
    if host.startswith("["):
        host = host[1:-1]
        if ":" not in host or not is_ip_literal(host):
            raise TargetParseError(_INVALID_ORIGIN)
    elif not HOSTNAME_PATTERN.fullmatch(host):
        raise TargetParseError(_INVALID_ORIGIN)
    return host, port


def _connect(host: str, port: int) -> _Inbox:
    # RFC 8314 §3.2 and RFC 8997 §3. Construct the client context explicitly
    # so SSLKEYLOGFILE cannot cause session keys to be written to disk.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_default_certs()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.hostname_checks_common_name = False
    return _Inbox(host, port, ssl_context=context, timeout=_TIMEOUT_SECONDS)


def _login(client: _Inbox, user: str, password: Callable[[], str]) -> None:
    # RFC 9051 §6.2.3 prohibits LOGIN if the peer advertises LOGINDISABLED.
    if client.state != "NONAUTH" or "LOGINDISABLED" in client.capabilities:
        raise OSError("IMAP login unavailable")
    secret = password()
    if not secret.strip() or not re.fullmatch(r"[ -~]{1,1024}", secret):
        raise TargetParseError("Invalid IMAPS app password")
    client.login(user, secret)


def _number(value: bytes) -> int:
    """Accept only nonzero IMAP numbers, never sequence sets from a server."""
    if not re.fullmatch(rb"[1-9]\d{0,9}", value) or int(value) > _MAX_NUMBER:
        raise ValueError("invalid IMAP number")
    return int(value)


def _recent_uids(client: _Inbox, domain: str) -> tuple[int, ...]:
    """RFC 9051 §§6.3.3, 6.4.9. Search by sequence range but fetch only by UID."""
    match client.select("INBOX", readonly=True):
        case "OK", [bytes() as count]:
            total = _number(count)
        case _:
            raise OSError("cannot examine INBOX")
    start = max(1, total - _WINDOW + 1)
    result = client.uid(
        "SEARCH",
        f"{start}:{total}",
        "UNDELETED",
        "SMALLER",
        str(MAX_MESSAGE_BYTES + 1),
        "FROM",
        f'"@{domain}"',
    )
    match result:
        case "OK", [bytes() as response]:
            values = response.split(maxsplit=_WINDOW)
        case _:
            raise OSError("IMAP search failed")
    if len(values) > min(total, _WINDOW):
        raise ValueError("oversized IMAP search result")
    uids = {_number(value) for value in values}
    if len(uids) != len(values):
        raise ValueError("duplicate UID")
    return tuple(sorted(uids, reverse=True))


def _metadata(prefix: bytes, trailer: bytes, uid: int) -> int:
    """FETCH attributes can precede or follow the literal. Require one UID and size."""
    if not trailer.endswith(b")"):
        raise ValueError("incomplete FETCH")
    match (prefix + trailer[:-1]).upper().split():
        case [b"UID", number, b"RFC822.SIZE", size] | [b"RFC822.SIZE", size, b"UID", number]:
            if _number(number) == uid:
                return _number(size)
    raise ValueError("invalid UID FETCH metadata")


def _peek(client: _Inbox, uid: int, section: str, limit: int) -> tuple[bytes, int]:
    """RFC 9051 §6.4.5. BODY.PEEK leaves flags intact, even on a writable account."""
    client.literal_limit = limit + 1
    try:
        result = client.uid(
            "FETCH", str(uid), f"(UID RFC822.SIZE BODY.PEEK[{section}]<0.{limit + 1}>)"
        )
    finally:
        client.literal_limit = 0
    match result:
        case "OK", [(bytes() as prefix, bytes() as data), bytes() as trailer]:
            match = _LITERAL.fullmatch(prefix)
        case _:
            raise OSError("missing IMAP literal")
    if not match or bool(match[2]) != bool(section) or int(match[3]) != len(data):
        raise ValueError("invalid IMAP literal")
    return data, _metadata(match[1], trailer, uid)


def _author(data: bytes) -> str | None:
    """Distinguish unusable headers from a different author on the same UID."""
    try:
        return message_author_domain(data)
    except TargetParseError:
        return None


def _original(client: _Inbox, domain: str) -> bytes:
    """SEARCH matches substrings. Check From before downloading, then recheck the original."""
    for uid in _recent_uids(client, domain):
        header, size = _peek(client, uid, _FROM_SECTION, _MAX_FROM_SECTION)
        if size > MAX_MESSAGE_BYTES or len(header) > _MAX_FROM_SECTION or _author(header) != domain:
            continue
        raw, reported = _peek(client, uid, "", size)
        if reported != size or len(raw) != size:
            raise ValueError("inconsistent IMAP message")
        # The From section alone cannot establish that the full headers are usable.
        author = _author(raw)
        if author is None:
            continue
        if author != domain:
            raise ValueError("inconsistent IMAP message")
        return raw
    raise OSError("no matching original")


def _disconnect(client: _Inbox) -> None:
    """LOGOUT normally closes the socket. Close it directly if the exchange fails."""
    try:
        client.logout()
    except _FAILURES:
        client.shutdown()
        raise


def collect_imaps(endpoint: str, domain: str, user: str, password: Callable[[], str]) -> bytes:
    """Read the newest exact author match among 20 recent messages from a test inbox.

    The callback supplies a dedicated account's app password only after peer validation.

    Raises:
        TargetParseError: Invalid input or no usable app password.
        OSError: IMAPS unavailable or no complete matching original.
    """
    host, port = _origin(endpoint)
    if not re.fullmatch(r"[a-zA-Z0-9@.+_-]{1,254}", user):
        raise TargetParseError("Invalid IMAPS user")
    try:
        expected = dns_name(domain.lower().removesuffix("."))
    except ValueError:
        raise TargetParseError("Invalid IMAPS sender domain") from None
    try:
        client = _connect(host, port)
        try:
            _login(client, user, password)
            return _original(client, expected)
        finally:
            _disconnect(client)
    except _FAILURES:
        # Discard server diagnostics and traceback context, which can include LOGIN or mail.
        failure = OSError("IMAPS unavailable or no matching original message")
    raise failure
