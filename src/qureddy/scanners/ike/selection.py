# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Check a single recorded IKEv1 Main Mode policy against the sender's complete alternatives."""

from __future__ import annotations

import hashlib
import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from qureddy.core.models import ProbeResult


_MAX_GROUP_ID = 65535
_BLOCK = re.compile(
    r"Main Mode Handshake returned\r?\n[ \t]+HDR=\(CKY-R=([a-fA-F0-9]{16})\)\r?\n"
    r"[ \t]+SA=\(([^()\r\n]+)\)\r?$",
    re.MULTILINE,
)


def _single_reply(text: str) -> bool:
    return (
        text.count("Handshake returned") == 1
        and text.count("SA=") == 1
        and "Notify" not in text
        and text.rstrip().endswith(" 1 returned handshake; 0 returned notify")
    )


def _main_block(text: str) -> tuple[bytes, str] | None:
    if not _single_reply(text):
        return None
    match = _BLOCK.search(text)
    if not match or int(match[1], 16) == 0:
        return None
    return bytes.fromhex(match[1]), match[2]


def main_reply(text: str) -> str | None:
    """Extract the reported policy, without treating an algorithm or banner as proof."""
    block = _main_block(text)
    return block[1] if block else None


def _group_number(value: str) -> str | None:
    number = value.partition(":")[0]
    if re.fullmatch(r"[0-9]{1,5}", number) is None or not 0 < int(number) <= _MAX_GROUP_ID:
        return None
    return number


def _attributes(body: str) -> dict[str, str] | None:
    """Compare all attributes together. Group numbers identify groups across label changes."""
    fields: dict[str, str] = {}
    for item in body.split():
        match = re.fullmatch(r"([^=]+)=([^=]+)", item)
        if match is None or match[1] in fields:
            return None
        key, value = match.groups()
        fields[key] = value
    if not {"Enc", "Hash", "Group", "Auth"} <= fields.keys():
        return None
    number = _group_number(fields["Group"])
    if number is None:
        return None
    fields["Group"] = number
    return fields


def matches_main_reply(text: str, cookie: bytes, policy: str) -> bool:
    """Bind the decoded selection to the tool's complete reply on this attempt."""
    block = _main_block(text)
    if block is None or block[0] != cookie:
        return False
    fields = _attributes(policy)
    return fields is not None and fields == _attributes(block[1])


def _original_reply(probe: ProbeResult) -> str | None:
    """Only the full output from this successful attempt can verify a reply."""
    if probe.return_code or probe.failure_category:
        return None
    text = probe.parser_input or probe.stdout_excerpt
    if hashlib.sha256(text.encode()).hexdigest() != probe.stdout_sha256:
        return None
    return main_reply(text)


def matches_offer(reply: str | None, probe: ProbeResult) -> bool:
    """Require a complete, unmodified reply and a matching alternative on this attempt."""
    if not reply or not probe.ike_main_offers or _original_reply(probe) != reply:
        return False
    fields = _attributes(reply)
    return fields is not None and any(
        fields == _attributes(offer) for offer in probe.ike_main_offers
    )
