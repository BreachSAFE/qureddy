# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Outer headers and raw body -> sanitized observations at the wire boundaries.

The saved deliveries lack these MIME forms and exact-length lines. Construct
only the octets needed to distinguish header, body and attachment handling.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from qureddy.core.email_policy import DeliveryContext
from qureddy.scanners.email.message_format import (
    MAX_HEADER_BYTES,
    MAX_MESSAGE_BYTES,
    format_observations,
)

_FROM = b"From: sender@qureddy.test\r\n"


@pytest.mark.parametrize("ending", [b"\r\n", b"\n"])
def test_header_limit_counts_physical_octets_before_unfolding(ending: bytes) -> None:
    """Both lines fit alone. One additional byte crosses the limit on either line."""
    first = b"Subject: " + b"x" * 989
    folded = b" " + b"y" * 997
    assert format_observations(ending.join((first, folded, b"", b"body"))) == ()
    assert format_observations(first + b"x" + ending * 2) == ("long_header",)
    assert format_observations(first + ending + folded + b"y") == ("long_header",)


def test_internationalized_header_limit_uses_octets() -> None:
    """RFC 6532 §3.4 counts UTF-8 octets even when display width is shorter."""
    header = ("Subject: " + "名" * 329 + "é").encode()
    assert format_observations(header + b"\r\n\r\n") == ()
    assert format_observations(header + b"!" + b"\r\n\r\n") == ("long_header",)


@pytest.mark.parametrize(
    "message",
    [
        b"Content-Type: application/octet-stream\nContent-Transfer-Encoding: base64\n\nAAEC\n",
        b"CONTENT-TYPE:\r\n Application/Octet-Stream; name=private.bin\r\n\r\ndata",
        b"Content-Transfer-Encoding:\r\n\tBinary \r\n\r\ndata",
        b"Subject: Example\n\nraw\x00body",
    ],
)
def test_binary_indicator_uses_outer_declaration_or_raw_nul(message: bytes) -> None:
    """A label covers encoded binary media, declared binary transfer or a raw body NUL."""
    assert format_observations(_FROM + message) == ("binary_body",)


@pytest.mark.parametrize(
    "message",
    [
        "Content-Transfer-Encoding: 8bit\r\n\r\nMünchen 東京".encode(),
        b"Content-Transfer-Encoding: base64\r\n\r\nAAEC\r\n",
        b"Content-Type: text/plain\n\nContent-Type: application/octet-stream\n" + b"a" * 10000,
        b"Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\n"
        b"Content-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n"
        b"Content-Disposition: attachment\r\n\r\nAAEC\r\n--x--\r\n",
        b"Content-Type: application/octet-stream-other\r\n\r\nbody",
        b"Content-Type: text/plain\r\nContent-Type: application/octet-stream\r\n\r\nbody",
        b"Content-Transfer-Encoding: binary\nContent-Transfer-Encoding: base64\n\nAAEC",
        b"Subject: binary\x00header\r\n\r\nordinary body",
    ],
)
def test_text_nested_mime_and_ambiguous_declarations_are_not_binary(message: bytes) -> None:
    """Neither a decoded attachment nor malformed header bytes describe the raw body."""
    assert format_observations(_FROM + message) == ()


def test_each_observation_appears_once_without_message_values() -> None:
    """A declaration and NUL together still produce one neutral binary label."""
    raw = _FROM + (b"X-Private: " + b"a" * 10000 + b"\n") * 2
    raw += b"Content-Type: application/octet-stream\n\nprivate\x00data"
    assert format_observations(raw) == ("binary_body", "long_header")


def test_only_bounded_bytes_are_examined() -> None:
    """Adapters reject oversize inputs. Direct checks also stop at both byte limits."""
    headers = b"X: abc\r\n" * (MAX_HEADER_BYTES // 8)
    assert format_observations(headers + b"Content-Transfer-Encoding: binary\r\n\r\n") == ()
    body = (_FROM + b"\r\n").ljust(MAX_MESSAGE_BYTES - 1, b"a")
    assert format_observations(body + b"\x00") == ("binary_body",)
    assert format_observations(body + b"a\x00") == ()


@pytest.mark.parametrize("name", ["delivery.eml", "arc.eml"])
def test_saved_signed_messages_have_no_format_warnings(name: str) -> None:
    """The signed samples must not gain new warnings from folded signature fields."""
    raw = (Path(__file__).parent / "fixtures/email" / name).read_bytes()
    assert format_observations(raw) == ()


def test_context_excludes_empty_observations_and_rejects_free_text_or_excess() -> None:
    """Context exports only a bounded vocabulary, never arbitrary message fragments."""
    fields = {"run_id": "a" * 32, "dkim_examination": "unsigned"}
    assert "format_issues" not in DeliveryContext.model_validate(fields).model_dump()
    for issues in (["private text"], ["binary_body"] * 6):
        with pytest.raises(ValidationError, match="format_issues"):
            DeliveryContext.model_validate({**fields, "format_issues": issues})
