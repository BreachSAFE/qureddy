# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""The single local CBOM-to-document process boundary for HTML and PDF."""

from __future__ import annotations

import io
import subprocess
from typing import TYPE_CHECKING

from qureddy.output.cbom import render_cbom

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult


def convert_document(result: ScanResult, *, html: bool) -> bytes:
    """Send canonical CBOM bytes and keep converter diagnostics off report streams."""
    buffer = io.StringIO()
    render_cbom(result, buffer, reproducible=False, compact=True)
    try:
        proc = subprocess.run(  # noqa: S603 -- two fixed argument lists, no shell
            ["breachsafe-pdf", "-", "-html" if html else "-"],  # noqa: S607 -- PATH lookup intended
            input=buffer.getvalue().encode("utf-8"),
            capture_output=True,
            timeout=45,
            check=True,
        )
    except FileNotFoundError:
        raise RuntimeError("breachsafe-pdf not found on PATH") from None
    except subprocess.TimeoutExpired:
        raise RuntimeError("breachsafe-pdf timed out") from None
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(f"breachsafe-pdf failed (exit {exc.returncode})") from None
    return proc.stdout
