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

    Converts result to CBOM, pipes to breachsafe-pdf with -html flag.
    """
    cbom_buf = io.StringIO()
    render_cbom(result, cbom_buf, reproducible=False, compact=True)

    try:
        proc = subprocess.run(
            ["breachsafe-pdf", "-", "-html"],  # noqa: S607 -- PATH lookup intended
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
    html_bytes = proc.stdout
    if not html_bytes:
        raise RuntimeError("breachsafe-pdf produced empty HTML output")
    html_text = html_bytes.decode("utf-8")
    if "<html" not in html_text.lower() and "<!doctype" not in html_text.lower():
        raise RuntimeError("breachsafe-pdf output is not valid HTML")

    target = stream if stream is not None else sys.stdout
    target.write(html_text)
