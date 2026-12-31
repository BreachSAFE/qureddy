# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Operator configuration → scoped DNS transport for policy, mail routes and signing keys.

A zone-specific lab route and a general validating resolver have distinct
trust scopes. Once selected, neither can retry through the system resolver.
"""

from __future__ import annotations

import os
import ssl
from pathlib import Path
from typing import TYPE_CHECKING

import dns.flags
import dns.resolver

from qureddy.core.errors import TargetParseError
from qureddy.core.target_models import HOSTNAME_PATTERN, MAX_PORT, MIN_PORT, is_ip_literal
from qureddy.scanners.common.receipts import decode_receipt

if TYPE_CHECKING:
    from qureddy.core.dns_inventory import ParentDSProof

_MAX_CONFIG = 16384


def _config(filename: str) -> dict[str, object] | None:
    """Only the operator can supply routing hints, never the message or its headers."""
    base = os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config"
    path = Path(base) / "qureddy" / filename
    try:
        with path.open("rb") as stream:
            raw = stream.read(_MAX_CONFIG + 1)
    except FileNotFoundError:
        return None
    if len(raw) > _MAX_CONFIG:
        raise ValueError("oversized DNS configuration")
    return decode_receipt(raw)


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


def _validator_name(value: object) -> str:
    """The operator supplies the certificate identity, never a destination address."""
    if not isinstance(value, str) or not HOSTNAME_PATTERN.fullmatch(value) or is_ip_literal(value):
        raise ValueError("expected a validating resolver DNS name")
    return value.lower()


def _options(config: dict[str, object]) -> set[str]:
    """Choose one trust model for each question. No downgrade after a failed check."""
    options = set(config) - {"port"}
    if "port" not in config or not options or options - {"dnskey", "sts_port", "validator_name"}:
        raise ValueError("invalid loopback service configuration")
    if {"validator_name", "dnskey"} <= options:
        raise ValueError("choose either resolver validation or a DNSKEY pin")
    return options


class LoopbackResolver(dns.resolver.Resolver):
    """Scope lab services to one zone. Only verified DoT can serve ordinary names."""

    def __init__(self, zone: str | None, config: object) -> None:
        """Only direct verification or an authenticated validator can supply a trust verdict."""
        super().__init__(configure=False)
        if zone is None and (
            not isinstance(config, dict) or config.keys() != {"port", "validator_name"}
        ):
            raise ValueError("a general resolver requires a port and validator identity")
        self.zone = zone
        # Only the standalone DNS transaction can opt in to attached signature collection.
        self.inventory_owner: str | None = None
        # Per transaction only. Each candidate gets one attempt, even if the proof fails.
        self.delegation_expiry: dict[str, tuple[float, ParentDSProof | None]] = {}
        self.dnskey_queries: list[str] = []
        self.validator_name: str | None = None
        self.validator_context: ssl.SSLContext | None = None
        self.dnskey: str | None = None
        self.sts_port: int | None = None
        if isinstance(config, dict):
            options = _options(config)
            if "validator_name" in options:
                self.validator_name = _validator_name(config["validator_name"])
            if "dnskey" in options:
                self.dnskey = _pin(config)
                self.use_edns(edns=0, ednsflags=dns.flags.DO, payload=1232)
            if "sts_port" in options:
                self.sts_port = _port(config["sts_port"])
            config = config["port"]
        # The authenticated path owns its TLS connection. Never install a plaintext backup.
        self.nameservers = [] if self.validator_name else ["127.0.0.1"]
        self.port = _port(config)

    def contains(self, name: str) -> bool:
        """Compare complete labels, never string suffixes of an unrelated zone."""
        if self.zone is None:
            return ordinary_name(name)
        return name == self.zone or name.endswith(f".{self.zone}")

    def allows_routes(self, host: str) -> bool:
        """The lab requires an exact apex. Hosted MX records can cross ordinary zones."""
        return self.zone is None or self.zone == host

    def allows_inventory(self, name: str) -> bool:
        """Keys and delegation signals belong only to the requested ordinary domain."""
        return (
            self.zone is None and self.validator_name is not None and name == self.inventory_owner
        )


def ordinary_name(name: str) -> bool:
    """Apply the same boundary to targets, hosted exchangers and service labels."""
    return name.rsplit(".", 1)[-1] not in {"test", "localhost", "invalid", "local"}


def lab_resolver(name: str) -> LoopbackResolver | None:
    """Choose the longest configured suffix at a label boundary without changing defaults."""
    owner = name.removesuffix(".").lower()
    if not owner.endswith(".test"):
        return None
    zones = _config("test-dns.json") or {}
    while owner.endswith(".test"):
        if owner in zones:
            return LoopbackResolver(owner, zones[owner])
        owner = owner.partition(".")[2]
    return None


def configured_resolver(name: str) -> LoopbackResolver | None:
    """Never reuse a test DNSKEY or service override for an ordinary name."""
    owner = name.removesuffix(".").lower()
    if not ordinary_name(owner):
        return lab_resolver(owner)
    config = _config("dns-validator.json")
    return LoopbackResolver(None, config) if config is not None else None


def mail_resolver(host: str) -> LoopbackResolver | None:
    """Resolve operator configuration once for the whole mail transaction."""
    try:
        resolver = configured_resolver(host)
    except OSError, ValueError:
        raise TargetParseError("invalid internal DNS configuration") from None
    if resolver is None and host.endswith(".test"):
        raise TargetParseError("expected a configured .test mail domain")
    return resolver
