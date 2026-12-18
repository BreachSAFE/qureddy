# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Shared wire helpers for the two Nuclei-compatible JSONL projections."""

from __future__ import annotations

import ipaddress

#: Scheme to Nuclei template type. Unknown schemes pass through unchanged.
_NUCLEI_TYPES: dict[str, str] = {
    "tls": "ssl",
    "ssh": "ssh",
    "ike": "ike",
    "btc": "wallet",
    "eth": "wallet",
}


def _ip_or_none(host: str) -> str | None:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return None
    return host


def _nuclei_type(scheme: str) -> str:
    return _NUCLEI_TYPES.get(scheme, scheme)
