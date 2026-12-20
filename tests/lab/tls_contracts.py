# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Protocol-neutral TLS contracts shared by local lab tests.

These contracts are test-lab inputs and descriptive expectations. They do not
select product scanner behavior, create listeners, or execute probes.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType
from typing import Final, Literal


class TLSMode(StrEnum):
    """TLS entry path represented by a lab request."""

    DIRECT = "direct"
    STARTTLS = "starttls"


@dataclass(frozen=True, slots=True)
class TLSScanRequest:
    """Protocol-neutral connection input for a controlled TLS lab service."""

    host: str
    port: int
    protocol: str
    mode: TLSMode
    connect_timeout_seconds: float = 5.0
    handshake_timeout_seconds: float = 5.0
    sni: str | None = None

    def __post_init__(self) -> None:
        if not self.host.strip():
            raise ValueError("host must be non-empty")
        if not 1 <= self.port <= 65535:
            raise ValueError("port must be between 1 and 65535")
        if not self.protocol.strip():
            raise ValueError("protocol must be non-empty")
        if self.connect_timeout_seconds <= 0 or self.handshake_timeout_seconds <= 0:
            raise ValueError("TLS timeouts must be positive")


@dataclass(frozen=True, slots=True)
class TLSProfileExpectation:
    """Descriptive lab expectation; it does not request a crypto probe."""

    name: str
    description: str
    expectation_kind: Literal["descriptive"] = "descriptive"


@dataclass(frozen=True, slots=True, init=False)
class TLSProfileCatalog:
    """Immutable lookup catalog shared by local TLS lab tests."""

    _profiles: tuple[TLSProfileExpectation, ...]
    _by_name: Mapping[str, TLSProfileExpectation]

    def __init__(self, profiles: tuple[TLSProfileExpectation, ...]) -> None:
        by_name = {profile.name: profile for profile in profiles}
        if len(by_name) != len(profiles):
            raise ValueError("TLS profile names must be unique")
        object.__setattr__(self, "_profiles", profiles)
        object.__setattr__(self, "_by_name", MappingProxyType(by_name))

    @property
    def profiles(self) -> tuple[TLSProfileExpectation, ...]:
        """Return profiles in their declared deterministic order."""
        return self._profiles

    @property
    def names(self) -> tuple[str, ...]:
        """Return the declared profile names in deterministic order."""
        return tuple(profile.name for profile in self._profiles)

    def get(self, name: str) -> TLSProfileExpectation:
        """Return one descriptive expectation by name."""
        return self._by_name[name]


TLS_PROFILE_CATALOG: Final = TLSProfileCatalog(
    (
        TLSProfileExpectation(
            name="rsa-1024",
            description="Descriptive expectation for a weak RSA-1024 certificate fixture.",
        ),
        TLSProfileExpectation(
            name="tls1.0-1.1",
            description="Descriptive expectation for legacy TLS 1.0 and TLS 1.1 fixture coverage.",
        ),
        TLSProfileExpectation(
            name="3des-cbc",
            description="Descriptive expectation for a 3DES-CBC cipher fixture.",
        ),
    )
)


__all__ = [
    "TLS_PROFILE_CATALOG",
    "TLSMode",
    "TLSProfileCatalog",
    "TLSProfileExpectation",
    "TLSScanRequest",
]
