# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Optional local DNS for named lab zones, shared by policy and signature queries.

Only the operator's configured .test zones use loopback. All other names keep
the system resolver. A local failure must never retry with another resolver.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import dns.resolver

from qureddy.core.target_models import MAX_PORT, MIN_PORT

_MAX_CONFIG = 16384


def _zones() -> dict[str, object]:
    """Only the operator can supply routing hints, never the message or its headers."""
    base = os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config"
    path = Path(base) / "qureddy" / "test-dns.json"
    try:
        with path.open("rb") as stream:
            raw = stream.read(_MAX_CONFIG + 1)
    except FileNotFoundError:
        return {}
    if len(raw) > _MAX_CONFIG:
        raise ValueError("oversized test DNS configuration")
    try:
        zones = json.loads(raw)
    except RecursionError as exc:
        raise ValueError("invalid test DNS configuration") from exc
    if not isinstance(zones, dict):
        raise ValueError("expected test zone and loopback port mapping")
    return zones


def _lab_port(name: str) -> int | None:
    """Choose the longest configured suffix at a label boundary."""
    zones = _zones()
    while name.endswith(".test"):
        if name in zones:
            port = zones[name]
            if type(port) is not int or not MIN_PORT <= port <= MAX_PORT:
                raise ValueError("invalid loopback DNS port")
            return port
        name = name.partition(".")[2]
    return None


def lab_resolver(name: str) -> dns.resolver.Resolver | None:
    """Keep the resolver scoped to this question. Never change process defaults."""
    owner = name.removesuffix(".").lower()
    if not owner.endswith(".test"):
        return None
    port = _lab_port(owner)
    if port is None:
        return None
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = ["127.0.0.1"]
    resolver.port = port
    return resolver
