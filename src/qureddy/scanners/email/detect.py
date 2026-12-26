# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Distinguish a mail domain or web origin from an offline file or pipe.

explicit source → target domain check + selected file or stdin
path or named .eml/.json → infer domain from file
bare domain or mailbox → check the piped message
"""

from __future__ import annotations

from email.errors import MessageError
from email.headerregistry import Address
from pathlib import Path

from qureddy.core.errors import TargetParseError
from qureddy.core.target_models import HOSTNAME_PATTERN, domain_from_origin

INPUT_HINT = "pipe a message to stdin or supply a file path such as ./NAME, mail.eml or mail.json"


def _mailbox_domain(target: str) -> str:
    """Drop the local part before the target can reach a report or diagnostic."""
    try:
        mailbox = Address(addr_spec=target)
    except (MessageError, ValueError, IndexError, RecursionError) as exc:
        raise TargetParseError("invalid author mailbox") from exc
    if not mailbox.username:
        raise TargetParseError("missing mailbox name")
    return mailbox.domain


def _domain(target: str) -> str:
    """Validate both bare and mailbox domains with the same hostname rules."""
    if "@" in target:
        target = _mailbox_domain(target)
    if ":" in target:
        raise TargetParseError(
            "offline email input requires a saved message or receipt, not a port"
        )
    if not HOSTNAME_PATTERN.fullmatch(target.removesuffix(".")):
        raise TargetParseError("expected a mail domain, mailbox or file path such as ./NAME")
    return target


def _standalone_target(target: str) -> tuple[str | None, Path | None]:
    """Distinguish a path from an expected identity when no source was specified."""
    if host := domain_from_origin(target):
        return host, None
    file = Path(target)
    # A slash is legal in a mailbox local part (RFC 5322 §3.2.3). Only an
    # explicit path overrides a valid mailbox. Path normalizes away a leading ./.
    if file.anchor or target.startswith(("./", "../")):
        return None, file
    if "@" not in target and (file.name != target or file.suffix.lower() in {".eml", ".json"}):
        return None, file
    # A local receipt must never replace a domain-bound message on stdin (#1619).
    # Only unambiguous filenames such as "saved mail" need an existence check.
    try:
        return _domain(target), None
    except TargetParseError:
        if file.name != target or file.is_file():
            return None, file
        raise


def resolve_input(target: str, source: Path | None) -> tuple[str | None, Path | None]:
    """None means inferred domain or message stdin. Never reinterpret a missing path."""
    if source is not None:
        return _domain(target), None if source == Path("-") else source
    if target == "-":
        return None, None
    return _standalone_target(target)


def is_message(path: Path | None, raw: bytes) -> bool:
    """Stdin and .eml always carry untrusted mail. Sniff only unnamed file formats."""
    if path is None or path.suffix.lower() == ".eml":
        return True
    if path.suffix.lower() == ".json":
        return False
    return not raw.lstrip().startswith(b"{")
