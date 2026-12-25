# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""One public BIMI image → bounded HTTPS response without redirects or credentials.

Check every address before connecting to one numeric destination. Keep the
published hostname for certificate verification, SNI and the Host header.
"""

from __future__ import annotations

import re
import socket
import ssl
from contextlib import closing
from http import HTTPStatus
from http.client import HTTPS_PORT, HTTPException, HTTPSConnection
from ipaddress import ip_address
from urllib.parse import SplitResult, urlsplit

import dns.exception
import dns.resolver

from qureddy.core.target_models import HOSTNAME_PATTERN

_LIMIT = 64 * 1024
_TIMEOUT = 3
_INVALID_URI = re.compile(r"[^A-Za-z0-9._~:/?@$&'()*!+=%-]|%(?![0-9a-fA-F]{2})")


def location(value: str) -> SplitResult:
    """BIMI §4.3 uses one HTTPS URI with an FQDN and escaped commas."""
    if _INVALID_URI.search(value):
        raise ValueError("invalid BIMI URI")
    parts = urlsplit(value)
    _validate_origin(parts)
    return parts


def _validate_origin(parts: SplitResult) -> None:
    host = parts.hostname or ""
    if parts.scheme != "https" or "@" in parts.netloc or parts.netloc.endswith(":"):
        raise ValueError("expected a single HTTPS origin")
    if "." not in host or host.rsplit(".", 1)[1].isdigit() or not HOSTNAME_PATTERN.fullmatch(host):
        raise ValueError("expected a fully qualified DNS name")
    if parts.port == 0:
        raise ValueError("invalid port")


def _public_address(host: str) -> str:
    """An unusable or mixed public/private answer rules out the entire request."""
    answers = dns.resolver.resolve_name(f"{host}.", lifetime=_TIMEOUT, search=False)
    addresses = [ip_address(value) for value in answers.addresses()]
    for addr in addresses:
        if not addr.is_global or addr.is_multicast or addr.is_reserved:
            raise ValueError("non-public address")
    if not addresses:
        raise ValueError("no addresses")
    return str(min(addresses, key=lambda address: address.version))


class _LogoConnection(HTTPSConnection):
    """Connect without resolving the DNS name again after address validation."""

    def connect(self) -> None:
        address = _public_address(self.host)
        context = ssl.create_default_context()
        with socket.create_connection((address, HTTPS_PORT), timeout=_TIMEOUT) as stream:
            self.sock = context.wrap_socket(stream, server_hostname=self.host)


def _request_path(target: SplitResult) -> str:
    return (target.path or "/") + ("?" + target.query if target.query else "")


def _download(host: str, path: str) -> bytes | None:
    with closing(_LogoConnection(host, timeout=_TIMEOUT)) as connection:
        connection.request("GET", path, headers={"Accept": "image/svg+xml", "Connection": "close"})
        with connection.getresponse() as response:
            if response.status != HTTPStatus.OK:
                return None
            if response.headers.get_content_type() != "image/svg+xml":
                return None
            if response.headers.get("Content-Encoding", "identity").lower() not in {
                "identity",
                "gzip",
            }:
                return None
            raw = response.read(_LIMIT + 1)
            return raw if len(raw) <= _LIMIT else None


def fetch_svg(url: str) -> bytes | None:
    """Bound the transfer before decompression. Never expose server diagnostics or URLs."""
    try:
        target = location(url)
        if target.port not in {None, HTTPS_PORT} or not target.hostname:
            return None
        return _download(target.hostname, _request_path(target))
    except ValueError, OSError, HTTPException, dns.exception.DNSException:
        return None
