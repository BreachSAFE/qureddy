# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""PDF output adapter via breachsafe-pdf binary."""

from __future__ import annotations

import io
import subprocess
from typing import IO, TYPE_CHECKING

from qureddy.output.cbom import render_cbom

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult


def render_pdf(result: ScanResult, stream: IO[str] | None = None) -> None:
    """Render a ScanResult as PDF via breachsafe-pdf binary.

    Converts result to CBOM, pipes to breachsafe-pdf, writes PDF bytes.
    If stream is a file, writes to its underlying buffer.
    """
    cbom_buf = io.StringIO()
    render_cbom(result, cbom_buf, reproducible=True, compact=True)

    try:
        proc = subprocess.run(
            ["breachsafe-pdf", "-", "-"],
            input=cbom_buf.getvalue().encode(),
            capture_output=True,
            check=True,
        )
    except FileNotFoundError:
        raise RuntimeError("breachsafe-pdf not found; install it or add to PATH") from None

    # Write binary PDF data
    if hasattr(stream, "buffer"):
        stream.buffer.write(proc.stdout)
    elif hasattr(stream, "write"):
        stream.write(proc.stdout)
    else:
        # Fallback - shouldn't happen with proper stream
        import sys
        sys.stdout.buffer.write(proc.stdout)
