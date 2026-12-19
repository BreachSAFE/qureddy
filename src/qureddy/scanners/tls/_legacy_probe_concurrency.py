# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Bounded scheduling for one-cipher TLS probes."""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence
from concurrent.futures import CancelledError, Future, ThreadPoolExecutor, as_completed


def _cancel_pending[T](futures: dict[Future[tuple[T | None, bool]], int]) -> None:
    for future in futures:
        future.cancel()


def _collect_results[T](
    futures: dict[Future[tuple[T | None, bool]], int], deadline: float
) -> tuple[dict[int, T], set[int], bool]:
    values: dict[int, T] = {}
    completed_indices: set[int] = set()
    incomplete = False
    for future in as_completed(futures):
        try:
            index = futures[future]
            value, probe_incomplete = future.result()
        except CancelledError:
            incomplete = True
            continue
        completed_indices.add(index)
        incomplete = incomplete or probe_incomplete
        if value is not None:
            values[index] = value
        if time.monotonic() >= deadline:
            incomplete = True
            _cancel_pending(futures)
    return values, completed_indices, incomplete


def run_bounded_probes[T](
    candidates: Sequence[str],
    probe: Callable[[int, str], tuple[T | None, bool]],
    *,
    max_workers: int,
    deadline: float,
    executor: ThreadPoolExecutor | None = None,
) -> tuple[list[T], bool]:
    """Run every scheduled candidate within a shared worker/deadline budget."""
    owns_executor = executor is None
    executor = executor or ThreadPoolExecutor(
        max_workers=max_workers,
        thread_name_prefix="qureddy-tls-cipher",
    )
    futures = {
        executor.submit(probe, index, candidate): index
        for index, candidate in enumerate(candidates)
    }
    try:
        values, completed_indices, incomplete = _collect_results(futures, deadline)
    finally:
        if owns_executor:
            executor.shutdown(wait=True, cancel_futures=True)
    return [values[index] for index in sorted(values)], incomplete or (
        len(completed_indices) < len(candidates)
    )
