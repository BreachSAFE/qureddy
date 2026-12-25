# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Sanitized Exchange Server protocol CSV → one SMTP session without message text.

Microsoft Learn exchange/mail-flow/connectors/protocol-logging documents the
15.x nine-column layout. Reject older layouts and interleaved sessions. Keep
an advertised STARTTLS capability separate from successful TLS negotiation.
"""

from __future__ import annotations

import csv
import re
from datetime import datetime
from ipaddress import ip_address

from qureddy.core.email_policy import MailSession
from qureddy.core.target_models import MAX_PORT, MIN_PORT

_FIELDS = (
    "date-time,connector-id,session-id,sequence-number,local-endpoint,remote-endpoint,"
    "event,data,context"
)
_DIRECTIONS = {"SMTP Receive Protocol Log": "receive", "SMTP Send Protocol Log": "send"}
_TLS = re.compile(
    r"TLS protocol SP_PROT_TLS1(?:_([0-3]))?_(SERVER|CLIENT) negotiation succeeded"
    r"(?: using .*)?",
    re.IGNORECASE,
)
_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z")
_MAX_EVENTS = 4096
_COLUMNS = len(_FIELDS.split(","))


def _headers(lines: list[str]) -> dict[str, str]:
    """Consume only the protocol-log preamble, rejecting ambiguous metadata."""
    headers: dict[str, str] = {}
    while lines and lines[-1].startswith("#"):
        name, separator, value = lines.pop()[1:].partition(":")
        key = name.lower()
        if not separator or key in headers:
            raise ValueError("invalid Exchange log header")
        headers[key] = value.strip()
    return headers


def _layout(lines: list[str]) -> str:
    """Only explicit Send/Receive log metadata defines endpoint direction."""
    headers = _headers(lines)
    if not lines or headers.get("log-type") not in _DIRECTIONS:
        raise ValueError("expected a non-empty Exchange SMTP protocol log")
    if (
        headers.get("software") != "Microsoft Exchange Server"
        or not re.fullmatch(r"15\.[012](?:\.[0-9]+){2}", headers.get("version", ""))
        or headers.get("fields") != _FIELDS
    ):
        raise ValueError("expected a sanitized Exchange 15.x SMTP protocol log")
    return _DIRECTIONS[headers["log-type"]]


def _port(port: str) -> int:
    """Reject non-decimal ports before applying the shared TCP port bounds."""
    if not re.fullmatch(r"[0-9]{1,5}", port) or not MIN_PORT <= int(port) <= MAX_PORT:
        raise ValueError("invalid Exchange endpoint port")
    return int(port)


def _endpoint(value: str) -> tuple[str, int]:
    """Accept bracketed IPv6 or IPv4 paired with an explicit decimal TCP port."""
    host, sep, port = value.rpartition(":")
    if not sep or "%" in host:
        raise ValueError("invalid Exchange endpoint")
    address = ip_address(host[1:-1] if host.startswith("[") and host.endswith("]") else host)
    return str(address), _port(port)


def _event(line: str) -> list[str]:
    """Do not export raw SMTP commands, sender addresses or log comments."""
    try:
        row = next(csv.reader([line], strict=True))
    except csv.Error as exc:
        raise ValueError("invalid Exchange CSV") from exc
    if len(row) != _COLUMNS or row[6] not in {"+", "-", ">", "<", "*"} or "@" in line:
        raise ValueError("expected a sanitized Exchange SMTP event")
    if not all((row[2], _TIMESTAMP.fullmatch(row[0]), re.fullmatch(r"[0-9]{1,10}", row[3]))):
        raise ValueError("invalid Exchange event identity or time")
    return row


def _tls_signal(row: list[str], direction: str, fields: dict[str, object]) -> None:
    """An Exchange information event is distinct from a peer's SMTP reply."""
    server = ">" if direction == "receive" else "<"
    event, data, context = row[6:]
    if event == server and re.match(r"250[ -]", data) and "STARTTLS" in data[4:].upper().split():
        fields["starttls_advertised"] = True
    if event == "*":
        for value in (data, context):
            if match := _TLS.fullmatch(value):
                _record_negotiation(match, direction, fields)


def _record_negotiation(match: re.Match[str], direction: str, fields: dict[str, object]) -> None:
    """A bulk algorithm alone cannot identify a TLS ciphersuite or group."""
    expected = "SERVER" if direction == "receive" else "CLIENT"
    if match[2].upper() != expected or "tls" in fields:
        raise ValueError("contradictory Exchange TLS observations")
    fields["tls"] = "TLSv1." + (match[1] or "0")
    fields["outcome"] = "encrypted"


def _endpoints(first: list[str], direction: str) -> dict[str, object]:
    """A send connector is the SMTP client. A receive connector is the SMTP server."""
    local, remote = _endpoint(first[4]), _endpoint(first[5])
    client, server = (remote, local) if direction == "receive" else (local, remote)
    return {
        "client_ip": client[0],
        "client_port": client[1],
        "direction": direction,
        "receiver_ip": server[0],
        "receiver_port": server[1],
    }


def exchange_session(log: str) -> MailSession:
    """Bind one direction, connector, session ID and endpoint pair across all events."""
    lines = list(reversed(log.splitlines()))
    direction = _layout(lines)
    if len(lines) > _MAX_EVENTS:
        raise ValueError("too many Exchange events")
    first = _event(lines.pop())
    fields = _endpoints(first, direction)
    _tls_signal(first, direction, fields)
    observed = datetime.fromisoformat(first[0])
    sequences = {int(first[3])}
    for line in reversed(lines):
        row = _event(line)
        sequence = int(row[3])
        if (row[1:3], row[4:6]) != (first[1:3], first[4:6]) or sequence in sequences:
            raise ValueError("mixed or duplicate Exchange events")
        observed = min(observed, datetime.fromisoformat(row[0]))
        sequences.add(sequence)
        _tls_signal(row, direction, fields)
    return MailSession.model_validate({**fields, "utc": observed})
