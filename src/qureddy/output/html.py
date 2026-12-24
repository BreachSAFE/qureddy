# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""HTML output adapter via breachsafe-pdf binary."""

from __future__ import annotations

import io
import subprocess
import sys
from typing import IO, TYPE_CHECKING

from qureddy.output.cbom import render_cbom

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult


def render_html(result: ScanResult, stream: IO[str] | None = None) -> None:
    """Render a ScanResult as HTML via breachsafe-pdf binary.

    Converts result to CBOM, pipes to breachsafe-pdf with .html output.
    """
    cbom_buf = io.StringIO()
    render_cbom(result, cbom_buf, reproducible=True, compact=True)

    try:
        proc = subprocess.run(
            ["breachsafe-pdf", "-", "-html"],
            input=cbom_buf.getvalue().encode(),
            capture_output=True,
            check=True,
        )
    except FileNotFoundError:
        raise RuntimeError("breachsafe-pdf not found; install it or add to PATH") from None

    target = stream if stream is not None else sys.stdout
    target.write(proc.stdout.decode())
