# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""ScanResult → CBOM → breachsafe-pdf → checked PDF → output stream."""

from __future__ import annotations

import io
import sys
from typing import IO, TYPE_CHECKING

from qureddy.output.document import convert_document
from qureddy.output.email_document import validate_email_pdf

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult


def render_pdf(result: ScanResult, stream: IO[bytes] | IO[str] | None = None) -> None:
    """Render a ScanResult as PDF via breachsafe-pdf binary.

    Converts result to CBOM, pipes to breachsafe-pdf, writes PDF bytes.
    Accepts binary or text streams; uses buffer attribute when available.
    """
    pdf_bytes = convert_document(result, html=False)
    if not pdf_bytes:
        raise RuntimeError("breachsafe-pdf produced empty output")
    if not pdf_bytes.startswith(b"%PDF"):
        raise RuntimeError("breachsafe-pdf output is not a valid PDF (missing %PDF header)")

    if result.target.scheme == "email":
        validate_email_pdf(result, pdf_bytes)
    _write_pdf(stream, pdf_bytes)


def _write_pdf(stream: IO[bytes] | IO[str] | None, pdf_bytes: bytes) -> None:
    """Keep the validated bytes intact for both binary and buffered text streams."""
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
