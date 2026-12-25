# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Guard the email converter contract before a report reaches the caller (#1590).

    HTML → visible card text ┐
    PDF  → first page text  ┴→ exact identity and ungraded status → write or reject

A domain in the findings cannot repair an empty target. Inventory levels cannot
supply a domain verdict, even when a signature or session received a rating.
"""

from __future__ import annotations

import re
import subprocess
from html.parser import HTMLParser
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult

_NOT_VISIBLE = frozenset(
    {"head", "title", "style", "script", "noscript", "template", "svg", "canvas"}
)
_VOID = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "source",
        "track",
        "wbr",
    }
)
_HIDDEN_STYLE = re.compile(
    r"(?:display\s*:\s*none|visibility\s*:\s*(?:hidden|collapse)|opacity\s*:\s*0(?:\.0+)?)"
    r"\s*(?:!important\s*)?(?:;|}|$)",
    re.IGNORECASE,
)
_CARD_END = re.compile(r"(?<!\S)(?:CWE EXPOSURE|HIGHEST SEVERITY|FINDINGS)\b", re.IGNORECASE)
_CONTRADICTORY = re.compile(
    r"(?<!\S)(?:PQC\s*Ready|Limited\s*PQC|Not\s*Protected)\b", re.IGNORECASE
)
# The converter puts a timestamp and scan ID beside the title. Poppler can join
# the words in the explanatory line, but never use that line as the verdict.
_AUXILIARY = re.compile(
    r"(?<!\S)(?:BREACHSAFE|\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC|qr-scan-email-\S+"
    r"|Evidence ?import ?only\. ?No ?domain ?grade\."
    r")(?!\S)"
)


class _VisibleText(HTMLParser):
    """Collect text nodes outside hidden subtrees in the static converter template."""

    def __init__(self) -> None:
        super().__init__()
        self.parts: list[str] = []
        self._hidden: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        """An inner element cannot make text inside a hidden container count."""
        if tag in _VOID:
            return
        attributes = dict(attrs)
        if (
            self._hidden
            or tag in _NOT_VISIBLE
            or "hidden" in attributes
            or attributes.get("aria-hidden") == "true"
            or _HIDDEN_STYLE.search(attributes.get("style") or "")
        ):
            self._hidden.append(tag)

    def handle_endtag(self, tag: str) -> None:
        """Resume collecting only after the hidden container closes."""
        if self._hidden and self._hidden[-1] == tag:
            self._hidden.pop()

    def handle_data(self, data: str) -> None:
        """Ignore attributes, comments and non-rendered content."""
        # This static template has no CSS visibility rules. With such a rule,
        # text nodes alone cannot establish whether the card is displayed.
        if self.lasttag == "style" and _HIDDEN_STYLE.search(data):
            raise RuntimeError("cannot verify email report header visibility")
        if not self._hidden:
            self.parts.append(data)


def _validate_header(result: ScanResult, text: str) -> None:
    """Accept each exact field once, in either column order, without additional grades."""
    visible = " ".join(text.split())
    if _CONTRADICTORY.search(visible.partition(" FINDINGS")[0]):
        raise RuntimeError("unexpected email report verdict")
    header = _CARD_END.split(visible, maxsplit=1)[0]
    levels = sorted(result.summary.nist_quantum_security_levels or ())
    inventory = ", ".join(map(str, levels)) or "Unreported"
    fields = (
        f"NIST INVENTORY {inventory}",
        f"QuReddy Report v{result.scan.scanner_version}",
        f"TARGET {result.target.locator}",
        "QUSCORE™ Ungraded",
        "READINESS unknown",
    )
    for field in fields:
        header, occurrences = re.subn(rf"(?<!\S){re.escape(field)}(?!\S)", " ", header)
        if occurrences != 1:
            raise RuntimeError("missing or ambiguous email report header")
    # Reject extra verdict text, including the obsolete NIST-based status card.
    if _AUXILIARY.sub("", header).strip():
        raise RuntimeError("unexpected email report header content")


def validate_email_html(result: ScanResult, html: str) -> None:
    """Validate the converted document before writing any text to its destination."""
    parser = _VisibleText()
    parser.feed(html)
    parser.close()
    _validate_header(result, " ".join(parser.parts))


def validate_email_pdf(result: ScanResult, pdf: bytes) -> None:
    """Read only the first page through pipes. Never expose PDF text or extractor errors."""
    if not pdf.startswith(b"%PDF-") or not pdf.rstrip().endswith(b"%%EOF"):
        raise RuntimeError("incomplete email PDF")
    try:
        extracted = subprocess.run(
            ["pdftotext", "-raw", "-f", "1", "-l", "1", "-enc", "UTF-8", "-", "-"],  # noqa: S607 -- PATH lookup intended
            input=pdf,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=10,
            check=True,
        )
        text = extracted.stdout.decode("utf-8")
    except OSError, subprocess.SubprocessError, UnicodeError:
        raise RuntimeError("could not validate email PDF with pdftotext") from None
    _validate_header(result, text)
