# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Exact probe invocations for verbose Rich4 output."""

from __future__ import annotations

from typing import TYPE_CHECKING

from rich import box
from rich.table import Table

if TYPE_CHECKING:
    from qureddy.core.models import ProbeResult, ScanResult


def _probe_rows(result: ScanResult) -> list[tuple[tuple[str, ...], ProbeResult]]:
    """Collect one row per distinct probe invocation."""
    seen: set[tuple[str, ...]] = set()
    rows = []
    for evidence in result.evidence:
        probe = evidence.probe_result
        if probe is None:
            continue
        command = (probe.command.executable, *probe.command.args)
        if command in seen:
            continue
        seen.add(command)
        rows.append((command, probe))
    return rows


def commands_table(result: ScanResult) -> Table | None:
    """Render each distinct probe invocation with its execution metadata."""
    rows = _probe_rows(result)
    if not rows:
        return None
    table = Table(
        title="Commands run (-vvv)",
        title_style="bold cyan",
        header_style="bold cyan",
        box=box.SIMPLE_HEAD,
        pad_edge=False,
    )
    table.add_column("Command", overflow="fold")
    table.add_column("Return", justify="right")
    table.add_column("Duration", justify="right")
    table.add_column("Attempt", justify="right")
    table.add_column("Failure", style="red")
    for command, probe in rows:
        table.add_row(
            " ".join(command),
            str(probe.return_code),
            f"{probe.duration_ms}ms",
            str(probe.attempt_number),
            probe.failure_category.value if probe.failure_category is not None else "—",
        )
    return table
