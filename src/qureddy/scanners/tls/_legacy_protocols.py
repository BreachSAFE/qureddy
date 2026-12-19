# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Protocol-lane orchestration for legacy TLS probing."""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from typing import TYPE_CHECKING

from qureddy.scanners.tls.legacy_probe import (
    DEFAULT_TIMEOUT_SECONDS,
    INDIVIDUAL_SWEEP_BUDGET_SECONDS,
    LEGACY_PROTOCOLS,
    MAX_INDIVIDUAL_PROBE_WORKERS,
    probe_legacy_protocol,
)

if TYPE_CHECKING:
    from qureddy.scanners.tls.connection import StartTLSMode
    from qureddy.scanners.tls.legacy_probe import LegacyProtocolResult


def probe_all_legacy_protocols(
    openssl_path: str,
    host: str,
    port: int,
    sni: str | None,
    *,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
    starttls: StartTLSMode | None = None,
    legacy_compat: bool = False,
    native_fallback: bool = False,
    probe_executor: ThreadPoolExecutor | None = None,
    probe_deadline: float | None = None,
) -> tuple[LegacyProtocolResult, ...]:
    """Run every legacy protocol with one shared probe budget and executor."""
    owns_executor = probe_executor is None
    executor = probe_executor or ThreadPoolExecutor(
        max_workers=MAX_INDIVIDUAL_PROBE_WORKERS,
        thread_name_prefix="qureddy-tls-cipher",
    )
    deadline = probe_deadline or (time.monotonic() + INDIVIDUAL_SWEEP_BUDGET_SECONDS)
    try:
        return tuple(
            probe_legacy_protocol(
                openssl_path,
                host,
                port,
                sni,
                flag,
                version,
                timeout_seconds=timeout_seconds,
                starttls=starttls,
                legacy_compat=legacy_compat,
                native_fallback=native_fallback,
                probe_executor=executor,
                probe_deadline=deadline,
            )
            for flag, version in LEGACY_PROTOCOLS
        )
    finally:
        if owns_executor:
            executor.shutdown(wait=True, cancel_futures=True)
