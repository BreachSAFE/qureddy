# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Human-readable probe failures for the canonical Rich4 projection."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from rich import box
from rich.table import Table

if TYPE_CHECKING:
    from qureddy.core.models import ProbeResult, ScanResult

_OPENSSL_ERROR = re.compile(r"SSL routines:[^:]*:(?P<message>.+?):[^:]*\.c:\d+")
_ALERT_NUMBER = re.compile(r"SSL alert number (?P<number>\d+)")


def _error_line(probe: ProbeResult) -> str:
    """Choose the most useful captured stderr line without probing again."""
    lines = [line.strip() for line in probe.stderr_excerpt.splitlines() if line.strip()]
    if not lines:
        return "(no error output captured)"
    selected = next((line for line in lines if "alert" in line.lower()), None)
    selected = selected or next((line for line in lines if "timeout after" in line), None)
    selected = selected or lines[-1]
    match = _OPENSSL_ERROR.search(selected)
    if match is None:
        return selected
    alert = _ALERT_NUMBER.search(selected)
    message = match.group("message")
    return f"{message} (alert {alert.group('number')})" if alert else message


def _probe_label(probe: ProbeResult, fallback: str) -> str:
    """Name the probe by the key-exchange argument when one is present."""
    return next(
        (arg for arg in probe.command.args if "MLKEM" in arg or arg in {"X25519", "P-256"}),
        fallback,
    )


def errors_table(result: ScanResult) -> Table | None:
    """Render captured failure detail, or no section for a clean scan."""
    rows = []
    for evidence in result.evidence:
        probe = evidence.probe_result
        if probe is not None and probe.failure_category is not None:
            rows.append((_probe_label(probe, evidence.evidence_type), probe))
    if not rows:
        return None
    table = Table(
        title="Errors",
        title_style="bold cyan",
        header_style="bold cyan",
        box=box.SIMPLE_HEAD,
        pad_edge=False,
    )
    table.add_column("Probe", no_wrap=True)
    table.add_column("Attempt", justify="right")
    table.add_column("Detail", style="yellow")
    for label, probe in rows:
        table.add_row(label, str(probe.attempt_number), _error_line(probe))
    return table
