# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Standalone or bundled CBOM → isolated breachsafe-pdf process → stdout bytes."""

from __future__ import annotations

import io
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, Literal

from qureddy import __version__
from qureddy.output.cbom import render_cbom

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult


DocumentTheme = Literal["white", "black"]


def converter_path() -> Path:
    """Bind the embedded template to this installation, independent of PATH and cwd.

    The image and native build install the converter under the interpreter prefix.
    A different QuReddy version must not inherit a prior release's report renderer.
    """
    name = "breachsafe-pdf.exe" if sys.platform == "win32" else "breachsafe-pdf"
    return Path(sys.prefix) / "libexec" / "qureddy" / __version__ / name


def convert_document(
    result: ScanResult,
    *,
    html: bool,
    cbom: bytes | None = None,
    theme: DocumentTheme = "white",
    reproducible: bool = False,
) -> bytes:
    """Reuse the bundle's CBOM verbatim, including its serial number and timestamps."""
    if cbom is None:
        with io.StringIO() as buffer:
            render_cbom(result, buffer, reproducible=reproducible, compact=True)
            cbom = buffer.getvalue().encode("utf-8")
    return convert_cbom(cbom, html=html, theme=theme)


def convert_cbom(data: bytes, *, html: bool, theme: DocumentTheme = "white") -> bytes:
    """Pass existing CBOM bytes unchanged, including property order during replay."""
    # Keep presentation out of the CBOM. Converter flags precede both stream arguments.
    theme_args = ("--theme", "black") if theme == "black" else ()
    try:
        with tempfile.TemporaryDirectory(prefix="qureddy-converter-") as directory:
            proc = subprocess.run(  # noqa: S603 -- fixed converter arguments, no shell
                [converter_path(), *theme_args, "-", "-html" if html else "-"],
                cwd=directory,
                input=data,
                capture_output=True,
                timeout=45,
                check=True,
            )
    except FileNotFoundError:
        raise RuntimeError("QuReddy's private breachsafe-pdf is missing") from None
    except subprocess.TimeoutExpired:
        raise RuntimeError("breachsafe-pdf timed out") from None
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(f"breachsafe-pdf failed (exit {exc.returncode})") from None
    return proc.stdout
