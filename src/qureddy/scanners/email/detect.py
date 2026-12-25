# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Resolve one offline email input before opening any output."""

from __future__ import annotations

from email.errors import MessageError
from email.headerregistry import Address
from pathlib import Path

from qureddy.core.errors import TargetParseError
from qureddy.core.models import HOSTNAME_PATTERN


def _domain(target: str) -> str:
    """Drop the local part before the target can reach a report or diagnostic."""
    if "@" in target:
        try:
            mailbox = Address(addr_spec=target)
        except (MessageError, ValueError, IndexError, RecursionError) as exc:
            raise TargetParseError("invalid author mailbox") from exc
        if not mailbox.username:
            raise TargetParseError("missing mailbox name")
        target = mailbox.domain
    if ":" in target:
        raise TargetParseError(
            "offline email input requires a saved message or receipt, not a port"
        )
    if not HOSTNAME_PATTERN.fullmatch(target.removesuffix(".")):
        raise TargetParseError("expected a mail domain, mailbox, .eml or JSON file")
    return target


def resolve_input(target: str, source: Path | None) -> tuple[str | None, Path | None]:
    """None means inferred domain or message stdin. Never reinterpret a missing path."""
    file = Path(target)
    if source is not None:
        return _domain(target), None if source == Path("-") else source
    if target == "-":
        return None, None
    if file.suffix.lower() in {".eml", ".json"} or file.is_file():
        return None, file
    return _domain(target), None


def is_message(path: Path | None, raw: bytes) -> bool:
    """Stdin and .eml always carry untrusted mail. Sniff only unnamed file formats."""
    if path is None or path.suffix.lower() == ".eml":
        return True
    if path.suffix.lower() == ".json":
        return False
    return not raw.lstrip().startswith(b"{")
