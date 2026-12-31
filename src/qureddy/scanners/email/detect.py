# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Distinguish a mail domain or web origin from an offline file or pipe.

explicit source → target domain check + selected file or stdin
path or named .eml/.json → infer domain from file
bare domain or mailbox → check the piped message
"""

from __future__ import annotations

import re
from email.errors import MessageError
from email.headerregistry import Address
from ipaddress import IPv6Address
from pathlib import Path

from qureddy.core.errors import TargetParseError
from qureddy.core.target_models import HOSTNAME_PATTERN, ScanTarget, domain_from_origin
from qureddy.core.targets import parse_target
from qureddy.core.vocabulary import StartTLSMode

INPUT_HINT = "pipe a message to stdin or supply a file path such as ./NAME, mail.eml or mail.json"


# RFC 8314 §3.3. An explicit scheme chooses the connection mode even on a custom port.
_SMTP_PORTS = {"smtp": 587, "smtps": 465}
_SMTP_AUTHORITY = re.compile(r"(\[[a-fA-F0-9:.]+\]|[a-zA-Z0-9.-]+)(?::([0-9]{1,5}))?")
_BAD_SMTP = "expected a mail server as HOST:PORT, smtp://HOST or smtps://HOST"


def _smtp_authority(value: str) -> tuple[str, str] | None:
    """Route files, mailboxes and non-SMTP schemes back to input detection."""
    prefix, marker, authority = value.partition("://")
    if marker:
        scheme = prefix.lower()
        return (scheme, authority) if scheme in _SMTP_PORTS else None
    if ":" not in value or "/" in value or "@" in value or Path(value).is_file():
        return None
    return "", value


def _smtp_endpoint(scheme: str, authority: str) -> ScanTarget:
    """Validate the host and port without exposing a malformed authority."""
    match = _SMTP_AUTHORITY.fullmatch(authority)
    if not match or not (scheme or match[2]):
        raise TargetParseError(_BAD_SMTP)
    try:
        host = match[1].lower()
        if host.startswith("["):
            host = f"[{IPv6Address(host[1:-1])}]"
        return parse_target(f"{host}:{match[2] or _SMTP_PORTS[scheme]}")
    except TargetParseError, ValueError:
        raise TargetParseError(_BAD_SMTP) from None


def smtp_target(value: str) -> ScanTarget | None:
    """Only a bare host and port or an explicit SMTP authority selects a connection."""
    parsed = _smtp_authority(value)
    if parsed is None:
        return None
    scheme, authority = parsed
    endpoint = _smtp_endpoint(scheme, authority)
    protocol = scheme or ("smtps" if endpoint.port == _SMTP_PORTS["smtps"] else "smtp")
    return ScanTarget(
        original_input=value,
        host=endpoint.host,
        port=endpoint.port,
        sni=endpoint.sni,
        scheme="email",
        starttls_mode=None if protocol == "smtps" else StartTLSMode.SMTP,
        locator=protocol + endpoint.locator.removeprefix("tls"),
    )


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


def _is_message_path(file: Path, target: str) -> bool:
    """Recognize explicit paths without probing the filesystem."""
    # A slash is legal in a mailbox local part (RFC 5322 §3.2.3). Only an
    # explicit path overrides a valid mailbox. Path normalizes away a leading ./.
    if file.anchor or target.startswith(("./", "../")):
        return True
    return "@" not in target and (file.name != target or file.suffix.lower() in {".eml", ".json"})


def _standalone_target(target: str) -> tuple[str | None, Path | None]:
    """Distinguish a path from an expected identity when no source was specified."""
    if host := domain_from_origin(target):
        return host, None
    file = Path(target)
    if _is_message_path(file, target):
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
