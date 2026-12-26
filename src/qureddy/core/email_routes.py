# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""One SMTP route selection for live lab resolution and imported policy assessment."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from qureddy.core.target_models import HOSTNAME_PATTERN

if TYPE_CHECKING:
    from qureddy.core.dns import DNSRecord

_MX = re.compile(r"([0-9]{1,5})[ \t]+(\S+)")
_MAX_PREFERENCE = 65_535  # RFC 1035 §3.3.9, unsigned 16-bit MX preference.


def _mx_host(value: str) -> str | None:
    match = _MX.fullmatch(value.strip(" \t"))
    if not match or int(match[1]) > _MAX_PREFERENCE:
        raise ValueError("Malformed MX record.")
    if match[2] == ".":
        if int(match[1]) != 0:
            raise ValueError("RFC 7505 §3 requires preference zero for Null MX.")
        return None
    host = match[2].lower().removesuffix(".")
    if not HOSTNAME_PATTERN.fullmatch(host):
        raise ValueError("Malformed MX host.")
    return host


def _mx_hosts(values: tuple[str, ...]) -> set[str]:
    hosts = {_mx_host(value) for value in values}
    if None in hosts and len(hosts) != 1:
        raise ValueError("RFC 7505 §3 prohibits combining a Null MX with other mail exchangers.")
    return {host for host in hosts if host is not None}


def mx_routes(mx: DNSRecord | None) -> set[str] | None:
    """Reserve an empty set for explicit Null MX (RFC 7505 §3). None means unknown.

    Only confirmed NODATA permits an implicit MX (RFC 7672 §2.2.2).
    """
    if mx is None or not mx.usable_response or mx.status == "nxdomain":
        return None
    return {mx.name} if mx.status == "nodata" else _mx_hosts(mx.values)


def smtp_owners(hosts: set[str]) -> frozenset[str]:
    """Bind only the selected MX hosts to SMTP delivery over TCP port 25 (RFC 7672 §2.2.3)."""
    return frozenset(f"_25._tcp.{host}" for host in hosts)
