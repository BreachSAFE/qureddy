# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Shared verified HTTPS transport for BIMI images and MTA-STS policies."""

from __future__ import annotations

import socket
import ssl
from http.client import HTTPS_PORT, HTTPSConnection
from ipaddress import ip_address

import dns.exception
import dns.resolver

from qureddy.core.target_models import is_fqdn

_TIMEOUT = 3


def _public_address(host: str) -> str:
    """An unusable or mixed public/private answer rules out the entire request."""
    try:
        answers = dns.resolver.resolve_name(f"{host}.", lifetime=_TIMEOUT, search=False)
    except dns.exception.DNSException:
        raise OSError("policy host resolution failed") from None
    addresses = [ip_address(value) for value in answers.addresses()]
    for addr in addresses:
        if not addr.is_global or addr.is_multicast or addr.is_reserved:
            raise OSError("non-public policy address")
    if not addresses:
        raise OSError("no policy addresses")
    return str(min(addresses, key=lambda address: address.version))


class PolicyHTTPSConnection(HTTPSConnection):
    """Connect to one vetted address while keeping the original Host, SNI and DNS-ID."""

    def __init__(self, host: str, *, loopback_port: int | None = None) -> None:
        """Reserve alternate ports for explicitly configured loopback services."""
        self._loopback = loopback_port is not None
        if not is_fqdn(host) or host.lower().endswith(".test") != self._loopback:
            raise ValueError("expected a public host or a configured test service")
        self._tls = ssl.create_default_context()
        self._tls.hostname_checks_common_name = False
        port = HTTPS_PORT if loopback_port is None else loopback_port
        super().__init__(host, port, timeout=_TIMEOUT, context=self._tls)

    def connect(self) -> None:
        """Never resolve the name again after choosing the numeric destination."""
        address = "127.0.0.1" if self._loopback else _public_address(self.host)
        with socket.create_connection((address, self.port), timeout=_TIMEOUT) as stream:
            self.sock = self._tls.wrap_socket(stream, server_hostname=self.host)
