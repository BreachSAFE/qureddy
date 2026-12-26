# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""One public BIMI image → bounded HTTPS response without redirects or credentials.

Check every address before connecting to one numeric destination. Keep the
published hostname for certificate verification, SNI and the Host header.
"""

from __future__ import annotations

import re
from contextlib import closing
from http import HTTPStatus
from http.client import HTTPS_PORT, HTTPException
from urllib.parse import SplitResult, urlsplit

from qureddy.core.target_models import is_fqdn
from qureddy.scanners.email.policy_https import PolicyHTTPSConnection

_LIMIT = 64 * 1024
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
    if not is_fqdn(host):
        raise ValueError("expected a fully qualified DNS name")
    if parts.port == 0:
        raise ValueError("invalid port")


def _request_path(target: SplitResult) -> str:
    return (target.path or "/") + ("?" + target.query if target.query else "")


def _download(host: str, path: str) -> bytes | None:
    with closing(PolicyHTTPSConnection(host)) as connection:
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
    except ValueError, OSError, HTTPException:
        return None
