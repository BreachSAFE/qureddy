# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""DMARC mailboxes and TLS-RPT URIs → validated address or sanitized HTTPS origin."""

from __future__ import annotations

import re
from email.errors import MessageError
from email.headerregistry import Address
from urllib.parse import unquote, urlsplit

from pydantic import HttpUrl

from qureddy.core.target_models import HOSTNAME_PATTERN

# RFC 3986 §2 requires two hex digits per escape. In a TLS-RPT URI,
# RFC 8460 §3 additionally requires escaping comma, semicolon and '!'.
_INVALID_REPORT_URI = re.compile(r"[^A-Za-z0-9._~:/?#\[\]@$&'()*+=%-]|%(?![0-9A-Fa-f]{2})")
# RFC 6068 §6.2 includes a quoted-pair for a space. Address.addr_spec
# removes redundant quotes and escapes, so it cannot verify that spelling.
_QUOTED_LOCAL = re.compile(r'"(?:[\x21\x23-\x5b\x5d-\x7e]|\\[\x20-\x7e])+"')


def _mailbox_text(value: str) -> str:
    """A mailto destination carries one address. Never retain mail header parameters."""
    if not value.lower().startswith("mailto:"):
        return value
    # RFC 6068 §2, verified erratum 7919. & and = are data in the address.
    # The query delimiter remains excluded from this one-mailbox profile.
    if _INVALID_REPORT_URI.search(value) or any(ch in value for ch in "/?#[]"):
        raise ValueError("expected one reporting mailbox")
    return unquote(value[7:], errors="strict")


def _mailbox_spelling(value: str, address: str, mailbox: Address) -> bool:
    """Require a complete address without comments or trailing text."""
    if value.lower().startswith("mailto:") and address.startswith('"'):
        local, _, host = address.rpartition("@")
        return host == mailbox.domain and _QUOTED_LOCAL.fullmatch(local) is not None
    return mailbox.addr_spec == address


def report_address(value: str) -> str:
    """Check the decoded address, keeping the supplied URI encoded for export."""
    address = _mailbox_text(value)
    try:
        mailbox = Address(addr_spec=address)
    except (MessageError, ValueError, IndexError, RecursionError) as exc:
        raise ValueError("invalid reporting mailbox") from exc
    if not mailbox.username or not HOSTNAME_PATTERN.fullmatch(mailbox.domain):
        raise ValueError("expected a mailbox with a reporting domain")
    if not _mailbox_spelling(value, address, mailbox):
        raise ValueError("unexpected text in reporting mailbox")
    return value


def _report_authority(value: str) -> str:
    """Check the full URI before removing private paths, queries and fragments."""
    if _INVALID_REPORT_URI.search(value) or value.count("#") > 1:
        raise ValueError("invalid TLS reporting URI")
    parts = urlsplit(value)
    if parts.scheme != "https" or not parts.hostname or "@" in parts.netloc:
        raise ValueError("expected an HTTPS report destination without credentials")
    if not {"[", "]"}.isdisjoint(parts.path + parts.query + parts.fragment):
        raise ValueError("unescaped bracket in TLS reporting URI")
    return parts.netloc


def tls_report_origin(value: str) -> str:
    """Keep only an HTTPS origin. HttpUrl already validates bracketed IPv6 literals."""
    origin = HttpUrl(f"https://{_report_authority(value)}")
    host = (origin.host or "").removesuffix(".")
    if not host.startswith("[") and not HOSTNAME_PATTERN.fullmatch(host):
        raise ValueError("invalid TLS reporting host")
    return str(origin).removesuffix("/")


def _mailto_domain(raw: str) -> str:
    """RFC 6068 §2(4). Convert only escaped non-ASCII hosts to IDNA."""
    if not re.fullmatch(r"(?:[A-Za-z0-9.-]|%[a-fA-F0-9]{2})+", raw):
        raise ValueError("invalid reporting domain")
    # URL parsers rewrite numeric hosts as IPv4. Preserve ASCII mailbox domains.
    if re.search(r"%[89a-fA-F]", raw):
        domain = HttpUrl(f"https://{raw}").host or ""
    else:
        domain = unquote(raw).lower()
    if not HOSTNAME_PATTERN.fullmatch(domain):
        raise ValueError("invalid reporting domain")
    return domain


def tls_report_uri(value: object) -> str:
    """RFC 8460 §3 permits spaces and tabs around separators and requires a URI."""
    if not isinstance(value, str):
        raise ValueError("expected a TLS reporting URI")
    uri = value.strip(" \t")
    if uri.lower().startswith("https://"):
        return uri
    if not uri.lower().startswith("mailto:") or "@" not in uri:
        raise ValueError("expected a mailto or HTTPS reporting URI")
    # RFC 3986 §§6.2.2.1, 6.2.3. Preserve local-part case when merging duplicates.
    local, domain = uri[7:].rsplit("@", 1)
    return f"mailto:{local}@{_mailto_domain(domain)}"
