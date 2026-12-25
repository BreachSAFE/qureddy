# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Bounded original message -> outer format observations without retaining content.

Physical header lines -> length before unfolding
Outer MIME fields or a raw body NUL -> binary content indicator
Transport, encryption and attachment contents remain outside this check.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from qureddy.core.email_policy import MessageFormatIssue

MAX_HEADER_BYTES = 256 * 1024
MAX_MESSAGE_BYTES = 4 * 1024 * 1024
_MAX_LINE_OCTETS = 998
_BOUNDARY = re.compile(rb"(?:\A|\r?\n)\r?\n")


def _has_long_header(headers: bytes) -> bool:
    """RFC 5322 §§2.1.1, 2.2.3 and RFC 6532 §3.4 count physical octets excluding CRLF."""
    return any(len(line.removesuffix(b"\r")) > _MAX_LINE_OCTETS for line in headers.split(b"\n"))


def _declares_binary(headers: bytes) -> bool:
    """Recognize only unambiguous outer declarations, without decoding MIME parts."""
    unfolded = re.sub(rb"\r?\n(?=[ \t])", b"", headers).lower()
    media = re.findall(rb"^content-type:(.*)$", unfolded, re.MULTILINE)
    encoding = re.findall(rb"^content-transfer-encoding:(.*)$", unfolded, re.MULTILINE)
    # RFC 2046 §4.5.1 describes the media, including when encoded as base64.
    # RFC 2045 §6.2 describes the transfer encoding independently.
    return (
        len(media) == 1
        and media[0].partition(b";")[0].strip(b" \t\r") == b"application/octet-stream"
    ) or (len(encoding) == 1 and encoding[0].strip(b" \t\r") == b"binary")


def format_observations(raw: bytes) -> tuple[MessageFormatIssue, ...]:
    """Report each observed condition once. Input adapters enforce both size limits."""
    boundary = _BOUNDARY.search(raw, 0, MAX_HEADER_BYTES)
    headers = raw[: boundary.start() if boundary else MAX_HEADER_BYTES]
    issues: list[MessageFormatIssue] = []
    # RFC 2045 §§2.7-2.9 exclude NUL from 7bit and 8bit. High bits alone
    # are ordinary in UTF-8. RFC 3030 §3 BINARYMIME negotiation is not inferred.
    if _declares_binary(headers) or (
        boundary and raw.find(b"\x00", boundary.end(), MAX_MESSAGE_BYTES) >= 0
    ):
        issues.append("binary_body")
    if _has_long_header(headers):
        issues.append("long_header")
    return tuple(issues)
