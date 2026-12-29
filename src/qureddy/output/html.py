# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""ScanResult → standalone or bundled CBOM → breachsafe-pdf → checked HTML → output stream."""

from __future__ import annotations

import sys
from typing import IO, TYPE_CHECKING

from qureddy.output.document import DocumentTheme, convert_document
from qureddy.output.email_document import validate_email_html

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult


def render_html(
    result: ScanResult,
    stream: IO[str] | None = None,
    *,
    cbom: bytes | None = None,
    theme: DocumentTheme = "white",
    reproducible: bool = False,
) -> None:
    """Render a ScanResult as HTML via breachsafe-pdf binary.

    Use the supplied CBOM from this scan when writing a bundle.
    """
    html_text = _decode_html(
        convert_document(result, html=True, cbom=cbom, theme=theme, reproducible=reproducible)
    )
    if result.target.scheme == "email":
        validate_email_html(result, html_text, reproducible=reproducible)
    target = stream if stream is not None else sys.stdout
    target.write(html_text)


def _decode_html(html_bytes: bytes) -> str:
    """Reject empty or unexpected converter output before inspecting report fields."""
    if not html_bytes:
        raise RuntimeError("breachsafe-pdf produced empty HTML output")
    html_text = html_bytes.decode("utf-8")
    lowered = html_text.lower()
    if "<html" not in lowered and "<!doctype" not in lowered:
        raise RuntimeError("breachsafe-pdf output is not valid HTML")
    return html_text
