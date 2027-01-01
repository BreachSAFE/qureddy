# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Order the native IKEv2 exchanges: each key exchange method, then RFC 9370 additions.

``native`` owns one exchange. This module owns which exchanges are sent, in
what order, and when to stop.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from qureddy.scanners.ike import native
from qureddy.scanners.ike._packet import _ADDKE_SWEEP, _KE_SWEEP
from qureddy.scanners.ike.types import IKEParseStatus

if TYPE_CHECKING:
    from qureddy.scanners.ike.native import NativeProbe

__all__ = ["sweep"]

_EXPECTS = "INVALID_KE_PAYLOAD:expects_group_"


def _named_group(result: NativeProbe) -> int | None:
    """Return the group an INVALID_KE_PAYLOAD refusal names, RFC 7296 section 3.10.1."""
    notify = result.response.responder_notify or ""
    return int(notify.removeprefix(_EXPECTS)) if notify.startswith(_EXPECTS) else None


@dataclass(slots=True)
class _Sweep:
    """The exchanges sent so far and the first method the responder accepted."""

    host: str
    port: int
    timeout: float
    deadline: float | None
    openssl: str | None
    probes: list[NativeProbe] = field(default_factory=list)
    accepted: int | None = None

    def spent(self) -> bool:
        """True once the wall-clock budget for this sweep has passed."""
        return self.deadline is not None and time.monotonic() >= self.deadline

    def send(self, method: int, additional: int | None = None) -> NativeProbe | None:
        """Send one exchange and keep its result.

        Once one exchange has completed the responder is known to be live, so
        silence on a later offer is a refusal and a retry adds only delay.
        """
        result = native.probe(
            self.host,
            self.port,
            method,
            openssl=self.openssl,
            additional=additional,
            timeout=self.timeout,
            retries=0 if self.accepted is not None else 1,
        )
        if result is not None:
            self.probes.append(result)
        return result

    def _answered(self, method: int) -> bool:
        """Send one method and report whether the responder selected it."""
        result = self.send(method)
        return result is not None and result.response.status is IKEParseStatus.RESPONDED

    def offer(self, method: int) -> None:
        """Offer one key exchange method and follow the group a refusal names."""
        before = len(self.probes)
        answered = self._answered(method)
        if self.accepted is not None:
            return
        if answered:
            self.accepted = method
            return
        named = _named_group(self.probes[-1]) if len(self.probes) > before else None
        # A named group that is later in the sweep is reached in order.
        if named is None or named in _KE_SWEEP or self.spent():
            return
        if self._answered(named):
            self.accepted = named


def sweep(
    host: str,
    port: int = 500,
    *,
    openssl: str | None = None,
    timeout: float = 4.0,
    deadline: float | None = None,
) -> tuple[NativeProbe, ...]:
    """Probe every key exchange method, then RFC 9370 additions against one that worked.

    A method with no local public value is skipped and never reported as a
    refusal, so an unsupported local algorithm never reads as a responder fact.

    ``deadline`` is a ``time.monotonic()`` value. The sweep stops offering new
    exchanges once it passes, so a silent target costs a bounded wait and the
    exchanges already sent are kept.
    """
    state = _Sweep(host, port, timeout, deadline, openssl)
    for method in _KE_SWEEP:
        if state.spent():
            break
        state.offer(method)
    if state.accepted is not None:
        for method in _ADDKE_SWEEP:
            if state.spent():
                break
            state.send(state.accepted, method)
    return tuple(state.probes)
