# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Standalone or bundled CBOM → isolated breachsafe-pdf process → stdout bytes."""

from __future__ import annotations

import io
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

from qureddy.output.cbom import render_cbom

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult


def convert_document(result: ScanResult, *, html: bool, cbom: bytes | None = None) -> bytes:
    """Reuse the bundle's CBOM verbatim, including its serial number and timestamps."""
    if cbom is not None:
        return convert_cbom(cbom, html=html)
    buffer = io.StringIO()
    render_cbom(result, buffer, reproducible=False, compact=True)
    return convert_cbom(buffer.getvalue().encode("utf-8"), html=html)


def convert_cbom(data: bytes, *, html: bool) -> bytes:
    """Pass existing CBOM bytes unchanged, including property order during replay."""
    # Some older binaries treat -html as a filename. Never let them replace
    # the caller's files, even when the converter ultimately returns no output.
    binary = shutil.which("breachsafe-pdf")
    executable = str(Path(binary).absolute()) if binary else "breachsafe-pdf"
    try:
        with tempfile.TemporaryDirectory(prefix="qureddy-converter-") as directory:
            proc = subprocess.run(  # noqa: S603 -- fixed converter arguments, no shell
                [executable, "-", "-html" if html else "-"],
                cwd=directory,
                input=data,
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
