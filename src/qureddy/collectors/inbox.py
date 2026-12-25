# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Inbox collectors for MailHog HTTP API and IMAPS.

Fetches messages from inbox sources for email security analysis.
"""

from __future__ import annotations

import imaplib
import json
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass
from email import message_from_bytes
from email.message import Message
from typing import TYPE_CHECKING
from urllib.parse import ParseResult, urlparse

if TYPE_CHECKING:
    from collections.abc import Iterator


@dataclass
class InboxMessage:
    """A message retrieved from an inbox source."""

    raw: bytes
    message: Message
    source: str
    message_id: str | None


class InboxError(Exception):
    """Failed to fetch messages from inbox."""


def parse_inbox_url(url: str) -> ParseResult:
    """Parse and validate an inbox URL."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https", "imaps", "imap"):
        raise InboxError(f"unsupported inbox scheme: {parsed.scheme}")
    if not parsed.hostname:
        raise InboxError("inbox URL requires a hostname")
    return parsed


def _fetch_mailhog(parsed: ParseResult, *, timeout: float = 30.0) -> Iterator[InboxMessage]:
    """Fetch messages from MailHog HTTP API v2."""
    base = f"{parsed.scheme}://{parsed.hostname}"
    if parsed.port:
        base += f":{parsed.port}"
    api_url = f"{base}/api/v2/messages"

    try:
        req = urllib.request.Request(api_url)
        with urllib.request.urlopen(req, timeout=timeout) as response:
            data = json.loads(response.read().decode("utf-8"))

            for item in data.get("items", []):
                raw_content = item.get("Raw", {})
                raw_data = raw_content.get("Data", "")
                if isinstance(raw_data, str):
                    raw_bytes = raw_data.encode("utf-8")
                else:
                    raw_bytes = raw_data

                message = message_from_bytes(raw_bytes)
                message_id = message.get("Message-ID")

                yield InboxMessage(
                    raw=raw_bytes,
                    message=message,
                    source=f"mailhog:{parsed.hostname}",
                    message_id=message_id,
                )
    except urllib.error.URLError as exc:
        raise InboxError(f"MailHog API error: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise InboxError(f"MailHog API returned invalid JSON: {exc}") from exc


def _fetch_imaps(parsed: ParseResult, *, timeout: float = 30.0) -> Iterator[InboxMessage]:
    """Fetch messages from IMAPS inbox."""
    hostname = parsed.hostname
    port = parsed.port or 993
    username = parsed.username
    password = parsed.password

    if not username or not password:
        raise InboxError("IMAPS URL requires username and password")

    context = ssl.create_default_context()

    try:
        with imaplib.IMAP4_SSL(hostname, port, ssl_context=context, timeout=timeout) as imap:
            imap.login(username, password)
            imap.select("INBOX", readonly=True)

            _, message_numbers = imap.search(None, "ALL")
            if not message_numbers[0]:
                return

            for num in message_numbers[0].split():
                _, msg_data = imap.fetch(num, "(RFC822)")
                if msg_data and msg_data[0]:
                    raw_bytes = msg_data[0][1]
                    if isinstance(raw_bytes, bytes):
                        message = message_from_bytes(raw_bytes)
                        message_id = message.get("Message-ID")

                        yield InboxMessage(
                            raw=raw_bytes,
                            message=message,
                            source=f"imaps:{hostname}",
                            message_id=message_id,
                        )
    except imaplib.IMAP4.error as exc:
        raise InboxError(f"IMAP error: {exc}") from exc
    except ssl.SSLError as exc:
        raise InboxError(f"IMAPS TLS error: {exc}") from exc
    except TimeoutError as exc:
        raise InboxError(f"IMAPS timeout: {exc}") from exc


def fetch_inbox(url: str, *, timeout: float = 30.0) -> Iterator[InboxMessage]:
    """Fetch messages from an inbox URL.

    Supports:
    - MailHog HTTP API: http://host:8025 or https://host:8025
    - IMAPS: imaps://user:pass@host:993
    """
    parsed = parse_inbox_url(url)

    if parsed.scheme in ("http", "https"):
        yield from _fetch_mailhog(parsed, timeout=timeout)
    elif parsed.scheme in ("imaps", "imap"):
        yield from _fetch_imaps(parsed, timeout=timeout)
    else:
        raise InboxError(f"unsupported inbox scheme: {parsed.scheme}")
