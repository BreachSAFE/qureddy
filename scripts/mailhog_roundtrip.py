# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Send one tagged fixture to local MailHog and return its stored message.

Fixture -> SMTP DATA -> queue ID -> HTTP GET by ID -> checked Raw.Data -> stdout
"""

from __future__ import annotations

import json
import re
import secrets
import sys
from contextlib import closing
from http import HTTPStatus
from http.client import HTTPConnection
from pathlib import Path
from smtplib import SMTP
from urllib.parse import quote

FIXTURES = Path(__file__).resolve().parents[1] / "tests/fixtures/email"
HOST = "127.0.0.1"
SMTP_OK = 250


def _fixture(name: str) -> bytes:
    if name == "arc":
        return (FIXTURES / "arc.eml").read_bytes()
    signed = (FIXTURES / "delivery.eml").read_bytes()
    if name == "signed":
        return signed
    if name == "changed":
        return signed + b"Added after signing.\r\n"
    if name == "unsigned":
        # The fixture starts with a folded DKIM field followed by From.
        return signed[signed.index(b"\r\nFrom:") + 2 :]
    raise SystemExit("Expected signed, changed, unsigned or arc")


def _accepted(step: str, response: tuple[int, bytes]) -> bytes:
    code, reply = response
    if code != SMTP_OK:
        raise SystemExit(f"MailHog rejected {step} with SMTP {code}")
    return reply


def _deliver(message: bytes, tag: str) -> str:
    with SMTP(HOST, 1025, local_hostname="qureddy.test", timeout=5) as smtp:
        _accepted("EHLO", smtp.ehlo())
        _accepted("MAIL", smtp.mail("sender@qureddy.test"))
        _accepted("RCPT", smtp.rcpt(f"lab-{tag}@qureddy.test"))
        reply = _accepted("DATA", smtp.data(message))
    match = re.fullmatch(rb"Ok: queued as ([\w-]+={0,2}@[\w.-]+)", reply)
    if not match:
        raise SystemExit("MailHog omitted its queue ID")
    return match[1].decode("ascii")


def _retrieve(queue_id: str, message: bytes) -> bytes:
    # The download endpoint rebuilds headers. Raw.Data keeps signed field order.
    with closing(HTTPConnection(HOST, 8025, timeout=5)) as connection:
        connection.request("GET", "/api/v1/messages/" + quote(queue_id, safe=""))
        with connection.getresponse() as response:
            if response.status != HTTPStatus.OK:
                raise SystemExit(f"MailHog returned HTTP {response.status}")
            stored: str = json.loads(response.read(65536))["Raw"]["Data"]
    received = stored.encode()
    # MailHog may consume the last CRLF with the SMTP terminator.
    if received not in (message, message.removesuffix(b"\r\n")):
        raise SystemExit("MailHog returned different tagged message bytes")
    return received


if __name__ == "__main__":
    tag = secrets.token_hex(16)
    message = f"X-QuReddy-Lab: {tag}\r\n".encode() + _fixture(sys.argv[1])
    sys.stdout.buffer.write(_retrieve(_deliver(message, tag), message))
