# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Dedicated test inbox -> bounded sender search -> one original message.

Configured origin -> GET /api/v2/search -> exact envelope and author checks
MailHog Created -> newest matching Raw.Data -> normal message importer

The API supplies message bytes only. It cannot attest to SMTP transport.
"""

from __future__ import annotations

import json
import re
import ssl
from contextlib import closing
from datetime import datetime
from http import HTTPStatus
from http.client import HTTPS_PORT, HTTPConnection, HTTPException, HTTPSConnection
from urllib.parse import urlencode

from qureddy.core.errors import TargetParseError
from qureddy.core.target_models import HOSTNAME_PATTERN, MAX_PORT, MIN_PORT, is_ip_literal
from qureddy.scanners.email.eml import dns_name, message_author_domain
from qureddy.scanners.email.message_format import MAX_MESSAGE_BYTES

_TIMEOUT_SECONDS = 5
_MAX_ITEMS = 20
_MAX_RESPONSE_BYTES = 8 * 1024 * 1024
_ORIGIN = re.compile(r"(https?)://([a-zA-Z0-9.-]+|\[[0-9a-fA-F:.]+\])(?::([0-9]{1,5}))?")
_INVALID_ORIGIN = "Expected a MailHog HTTPS origin or http://127.0.0.1:PORT"
_CREATED = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(Z|[+-]\d\d:\d\d)")
type _Arrival = tuple[datetime, int]


def _https_host(host: str) -> str:
    """Unbracket only valid IPv6 literals. Do not let the HTTP parser rewrite an origin."""
    if host.startswith("["):
        address = host[1:-1]
        if ":" in address and is_ip_literal(address):
            return address
    elif HOSTNAME_PATTERN.fullmatch(host):
        return host
    raise TargetParseError(_INVALID_ORIGIN)


def _port(scheme: str, supplied: str | None) -> int:
    """Require an explicit port for loopback HTTP, even for port 80."""
    if supplied is None and scheme == "https":
        return HTTPS_PORT
    if supplied and MIN_PORT <= int(supplied) <= MAX_PORT:
        return int(supplied)
    raise TargetParseError(_INVALID_ORIGIN)


def _connection(endpoint: str) -> HTTPConnection:
    """Reject paths, userinfo and nonliteral HTTP hosts before opening a connection."""
    match = _ORIGIN.fullmatch(endpoint)
    if not match:
        raise TargetParseError(_INVALID_ORIGIN)
    scheme, host, supplied_port = match.groups()
    port = _port(scheme, supplied_port)
    if scheme == "http":
        if host != "127.0.0.1":
            raise TargetParseError(_INVALID_ORIGIN)
        return HTTPConnection(host, port, timeout=_TIMEOUT_SECONDS)
    return HTTPSConnection(
        _https_host(host),
        port,
        timeout=_TIMEOUT_SECONDS,
        context=ssl.create_default_context(),
    )


def _search(connection: HTTPConnection, domain: str) -> list[object]:
    """Fetch a single page. http.client never follows a redirect to another origin."""
    query = urlencode({"kind": "from", "query": f"@{domain}", "start": 0, "limit": _MAX_ITEMS})
    connection.request("GET", f"/api/v2/search?{query}")
    with connection.getresponse() as response:
        if response.status != HTTPStatus.OK:
            raise ValueError("unexpected search status")
        data = response.read(_MAX_RESPONSE_BYTES + 1)
    if len(data) > _MAX_RESPONSE_BYTES:
        raise ValueError("oversized search response")
    match json.loads(data.decode("utf-8")):
        case {"items": list() as items} if len(items) <= _MAX_ITEMS:
            return items
        case _:
            raise ValueError("invalid search result")


def _arrival(value: str) -> _Arrival:
    """Keep Go's RFC3339Nano precision when several deliveries share a microsecond."""
    match = _CREATED.fullmatch(value)
    if not match:
        raise ValueError("invalid MailHog receipt time")
    return datetime.fromisoformat(match[1] + match[3]), int((match[2] or "").ljust(9, "0"))


def _candidate(item: object, domain: str) -> tuple[_Arrival, bytes] | None:
    """The server search is a substring filter. Recheck both identities locally."""
    match item:
        case {
            "From": {"Domain": str() as sender},
            "Raw": {"Data": str() as message},
            "Created": str() as created,
        } if sender.lower() == domain:
            pass
        case _:
            return None
    # MailHog's JSON string can replace invalid UTF-8. Repaired bytes cannot
    # establish the original signature. Never rebuild a message from Content.
    if "\ufffd" in message:
        return None
    try:
        arrival = _arrival(created)
        raw = message.encode("utf-8")
        if len(raw) <= MAX_MESSAGE_BYTES and message_author_domain(raw) == domain:
            return arrival, raw
    except TargetParseError, ValueError, OverflowError, RecursionError:
        return None
    return None


def _latest(items: list[object], domain: str) -> bytes:
    """Sort by the inbox clock, independent of the sender-controlled Date header."""
    latest: tuple[_Arrival, bytes] | None = None
    for item in items:
        candidate = _candidate(item, domain)
        if candidate and (latest is None or candidate[0] > latest[0]):
            latest = candidate
    if latest is None:
        raise OSError("No matching original message in the MailHog search results")
    return latest[1]


def collect_mailhog(endpoint: str, domain: str) -> bytes:
    """Return the latest matching original on one page of a dedicated test inbox.

    Raises:
        TargetParseError: The configured origin or requested domain is invalid.
        OSError: The search failed or provided no usable matching original.
    """
    try:
        expected = dns_name(domain.lower().removesuffix("."))
    except ValueError:
        raise TargetParseError("Invalid MailHog sender domain") from None
    try:
        with closing(_connection(endpoint)) as connection:
            items = _search(connection, expected)
    except OSError, HTTPException, ValueError, RecursionError:
        # Neither network diagnostics nor the JSON decoder may expose mail in CLI errors.
        raise OSError("MailHog search unavailable") from None
    return _latest(items, expected)
