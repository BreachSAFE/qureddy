# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Received fields → redacted declarations, independent of observed SMTP sessions.

RFC 3848 §§1, 3 and RFC 6531 §4.3 define registered WITH tokens. They do
not authenticate the trace field. No relay name, address or date is retained.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from qureddy.core.email_policy import MAX_TRACE_HEADERS

if TYPE_CHECKING:
    from qureddy.core.email_policy import ReceivedProtocol

_TLS = frozenset({"ESMTPS", "ESMTPSA", "LMTPS", "LMTPSA", "UTF8SMTPS", "UTF8SMTPSA"})
_UNMARKED = frozenset({"SMTP", "ESMTP", "ESMTPA", "LMTP", "LMTPA", "UTF8SMTP", "UTF8SMTPA"})
_COMMENT = re.compile(r"\([^()]*\)")


def _protocol(field: str) -> ReceivedProtocol:
    """Skip ambiguous syntax instead of interpreting quoted text or comments as a clause."""
    text = _COMMENT.sub(" ", field).partition(";")[0]
    tokens = text.upper().split()
    if any(ch in text for ch in '()"\\') or tokens.count("WITH") != 1:
        return "other"
    index = tokens.index("WITH")
    if "BY" not in tokens[:index] or index + 1 >= len(tokens):
        return "other"
    protocol = tokens[index + 1]
    if protocol in _TLS:
        return "tls_claim"
    if protocol in _UNMARKED:
        return "unmarked"
    return "other"


def received_protocols(headers: list[str]) -> tuple[ReceivedProtocol, ...]:
    """Keep the most recent declarations first and bound the serialized array."""
    return tuple(_protocol(field) for field in headers[:MAX_TRACE_HEADERS])


def trace_summary(protocols: tuple[ReceivedProtocol, ...]) -> str:
    """An omitted TLS marker alone cannot establish a plaintext hop."""
    count = len(protocols)
    scope = f"First {count}" if count == MAX_TRACE_HEADERS else str(count)
    caveat = (
        "An omitted marker does not establish plaintext."
        if "unmarked" in protocols
        else "Transport requires independent session evidence."
    )
    return (
        f"{scope} Received headers. {protocols.count('tls_claim')} declare TLS, "
        f"{protocols.count('unmarked')} omit a TLS marker, {protocols.count('other')} other. "
        f"Unverified trace. {caveat}"
    )
