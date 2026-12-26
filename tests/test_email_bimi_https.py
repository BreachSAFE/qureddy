# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Logo transport stops before untrusted destinations or non-image responses."""

from __future__ import annotations

from email.message import Message
from http import HTTPStatus
from unittest.mock import MagicMock, patch

import dns.exception
import pytest

from qureddy.scanners.email.bimi_https import fetch_svg

_HOST = "img.example.org"
_URL = f"https://{_HOST}/brand.svg?rev=one"
_MODULE = "qureddy.scanners.email.bimi_https"


@pytest.mark.parametrize(
    "url",
    [
        "http://img.example.org/a",
        "https://img.example.org:8443/a",
        "https://img.example.org:0/a",
        "https://img.example.org:/a",
        "https://user@img.example.org/a",
        "https://img.example.org/a%2",
        "https://img.example.org/a,b",
        "https://img.example.org/a#fragment",
        "https://img.example.org/a b",
        "https://127.0.0.1/a",
        "https://[::1]/a",
        "https://localhost/a",
    ],
)
def test_no_resolution_of_invalid_destinations(url: str) -> None:
    with patch("dns.resolver.resolve_name") as lookup:
        assert fetch_svg(url) is None
    lookup.assert_not_called()


@pytest.mark.parametrize(
    "answers", [[], ["127.0.0.1"], ["::1"], ["ff02::1"], ["8.8.8.8", "10.0.0.1"], ["169.254.1.2"]]
)
def test_mixed_or_local_addresses_never_connect(answers: list[str]) -> None:
    with patch("dns.resolver.resolve_name") as lookup, patch("socket.create_connection") as connect:
        lookup.return_value.addresses.return_value = answers
        assert fetch_svg(_URL) is None
    lookup.assert_called_once_with(_HOST + ".", lifetime=3, search=False)
    connect.assert_not_called()


def test_resolver_timeout_does_not_escape() -> None:
    with patch("dns.resolver.resolve_name", side_effect=dns.exception.Timeout):
        assert fetch_svg(_URL) is None


def test_one_numeric_connection_preserves_hostname_and_tls_validation() -> None:
    with (
        patch("dns.resolver.resolve_name") as lookup,
        patch("socket.create_connection") as connect,
        patch("ssl.create_default_context") as context,
        patch(f"{_MODULE}.PolicyHTTPSConnection.getresponse", side_effect=TimeoutError),
    ):
        lookup.return_value.addresses.return_value = ["8.8.8.8"]
        assert fetch_svg(_URL) is None
    lookup.assert_called_once()
    connect.assert_called_once_with(("8.8.8.8", 443), timeout=3)
    context.return_value.wrap_socket.assert_called_once_with(
        connect.return_value.__enter__.return_value, server_hostname=_HOST
    )


@pytest.mark.parametrize(
    ("status", "media", "encoding", "size", "accepted"),
    [
        (HTTPStatus.OK, "image/svg+xml; charset=UTF-8", "identity", 65536, True),
        (HTTPStatus.OK, "image/svg+xml", "gzip", 12, True),
        (HTTPStatus.OK, "image/svg+xml", "identity", 65537, False),
        (HTTPStatus.OK, "image/svg+xml", "br", 12, False),
        (HTTPStatus.OK, "text/html", "identity", 12, False),
        (HTTPStatus.FOUND, "image/svg+xml", "identity", 12, False),
    ],
)
def test_bounded_single_get(
    status: HTTPStatus, media: str, encoding: str, size: int, *, accepted: bool
) -> None:
    headers = Message()
    headers["Content-Type"] = media
    headers["Content-Encoding"] = encoding
    data = b"x" * size
    response = MagicMock(status=status, headers=headers)
    response.read.return_value = data
    with patch(f"{_MODULE}.PolicyHTTPSConnection") as client:
        connection = client.return_value
        connection.getresponse.return_value.__enter__.return_value = response
        assert fetch_svg(_URL) == (data if accepted else None)
    client.assert_called_once_with(_HOST)
    connection.request.assert_called_once_with(
        "GET", "/brand.svg?rev=one", headers={"Accept": "image/svg+xml", "Connection": "close"}
    )
    connection.close.assert_called_once()
    if accepted:
        response.read.assert_called_once_with(65537)
