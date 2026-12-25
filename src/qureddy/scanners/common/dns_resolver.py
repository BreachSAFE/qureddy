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

import dns.flags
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


def _port(value: object) -> int:
    """Ports must be explicitly configured integers, never booleans or hostnames."""
    if type(value) is not int or not MIN_PORT <= value <= MAX_PORT:
        raise ValueError("invalid loopback service port")
    return value


def _pin(config: dict[str, object]) -> str:
    """Reject incomplete pins instead of silently reverting to an unverified service."""
    key = config["dnskey"]
    if not isinstance(key, str) or not key.strip():
        raise ValueError("expected a DNSKEY")
    return key.strip()


class LabResolver(dns.resolver.Resolver):
    """Bind an operator-configured zone to loopback, optionally with a pinned zone key."""

    def __init__(self, zone: str, config: object) -> None:
        """Use DNSSEC OK only to request signatures. The AD flag never grants trust."""
        super().__init__(configure=False)
        self.zone = zone
        self.dnskey: str | None = None
        self.sts_port: int | None = None
        if isinstance(config, dict):
            options = set(config) - {"port"}
            if "port" not in config or not options or not options <= {"dnskey", "sts_port"}:
                raise ValueError("invalid loopback service configuration")
            if "dnskey" in options:
                self.dnskey = _pin(config)
                self.use_edns(edns=0, ednsflags=dns.flags.DO, payload=1232)
            if "sts_port" in options:
                self.sts_port = _port(config["sts_port"])
            config = config["port"]
        self.nameservers = ["127.0.0.1"]
        self.port = _port(config)

    def contains(self, name: str) -> bool:
        """Compare complete labels, never string suffixes of an unrelated zone."""
        return name == self.zone or name.endswith(f".{self.zone}")


def lab_resolver(name: str) -> LabResolver | None:
    """Choose the longest configured suffix at a label boundary without changing defaults."""
    owner = name.removesuffix(".").lower()
    if not owner.endswith(".test"):
        return None
    zones = _zones()
    while owner.endswith(".test"):
        if owner in zones:
            return LabResolver(owner, zones[owner])
        owner = owner.partition(".")[2]
    return None
