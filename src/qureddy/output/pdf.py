# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""PDF output adapter via breachsafe-pdf binary."""

from __future__ import annotations

import io
import subprocess
import sys
from typing import IO, TYPE_CHECKING

from qureddy.output.cbom import render_cbom

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult


def render_pdf(result: ScanResult, stream: IO[bytes] | IO[str] | None = None) -> None:
    """Render a ScanResult as PDF via breachsafe-pdf binary.

    Converts result to CBOM, pipes to breachsafe-pdf, writes PDF bytes.
    Accepts binary or text streams; uses buffer attribute when available.
    """
    cbom_buf = io.StringIO()
    render_cbom(result, cbom_buf, reproducible=False, compact=True)

    try:
        proc = subprocess.run(
            ["breachsafe-pdf", "-", "-"],  # noqa: S607 -- PATH lookup intended
            input=cbom_buf.getvalue().encode("utf-8"),
            capture_output=True,
            timeout=45,
            check=True,
        )
    except FileNotFoundError:
        raise RuntimeError("breachsafe-pdf not found; install it or add to PATH") from None
    except subprocess.TimeoutExpired:
        raise RuntimeError("breachsafe-pdf timed out") from None
    except subprocess.CalledProcessError as exc:
        # Diagnostics from the external process may contain private scan metadata.
        raise RuntimeError(f"breachsafe-pdf failed (exit {exc.returncode})") from None

    # Validate converter output (#1524)
    pdf_bytes = proc.stdout
    if not pdf_bytes:
        raise RuntimeError("breachsafe-pdf produced empty output")
    if not pdf_bytes.startswith(b"%PDF"):
        raise RuntimeError("breachsafe-pdf output is not a valid PDF (missing %PDF header)")

    # Write binary PDF data to the appropriate output
    if stream is None:
        sys.stdout.buffer.write(pdf_bytes)
    elif isinstance(stream, io.BytesIO):
        # BytesIO stream (#1523)
        stream.write(pdf_bytes)
    elif hasattr(stream, "buffer"):
        # Text stream with underlying binary buffer (e.g., sys.stdout wrapper)
        stream.buffer.write(pdf_bytes)
    elif hasattr(stream, "mode") and "b" in getattr(stream, "mode", ""):
        # Binary file stream
        stream.write(pdf_bytes)  # type: ignore[arg-type]  # runtime-checked binary mode
    elif isinstance(stream, io.BufferedWriter | io.RawIOBase):
        # Direct binary stream
        stream.write(pdf_bytes)
    else:
        raise RuntimeError(f"unsupported stream type for PDF output: {type(stream).__name__}")
