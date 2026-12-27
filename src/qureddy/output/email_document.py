# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Guard the email converter contract before a report reaches the caller (#1590).

    HTML → visible card text ┐
    PDF  → first page text  ┴→ exact identity, grade and scope → write or reject

A domain in the findings cannot repair an empty target. Inventory levels cannot
supply a domain verdict, even when a signature or session received a rating.
"""

from __future__ import annotations

import re
import subprocess
from html.parser import HTMLParser
from typing import TYPE_CHECKING

from qureddy.core.email_score import EmailScore
from qureddy.output.cbom_email import smtp_algorithms
from qureddy.output.cbom_interpretation import document_action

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
_FINDINGS = re.compile(r"(?<!\S)FINDINGS\b", re.IGNORECASE)
_EXTRA_CARD = re.compile(
    r"(?<!\S)(?:QuReddy Report|TARGET|QUSCORE(?:™|TM)?|READINESS|NIST INVENTORY|"
    r"NEGOTIATED KEX|ISSUER SIGNATURE)(?!\S)",
    re.IGNORECASE,
)
_CONTRADICTORY = re.compile(
    r"(?<!\S)(?:PQC\s*Ready|Limited\s*PQC|Not\s*Protected)\b", re.IGNORECASE
)
# The converter puts a timestamp and scan ID beside the title. Poppler can join
# the words in the explanatory line, but never use that line as the verdict.
_AUXILIARY = re.compile(
    r"(?<!\S)(?:BREACHSAFE|\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC|qr-scan-email-\S+"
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


def report_header(text: str) -> str:
    """Separate the summary from finding prose and reject conflicting cards in the margins."""
    visible = " ".join(text.partition("\f")[0].split())
    summary = _FINDINGS.split(visible, maxsplit=1)[0]
    header = _CARD_END.split(summary, maxsplit=1)[0]
    if _EXTRA_CARD.search(summary[len(header) :]):
        raise RuntimeError("unexpected repeated report field")
    if _CONTRADICTORY.search(summary):
        raise RuntimeError("unexpected email report verdict")
    return header


def _remove_assessment(result: ScanResult, header: str) -> str:
    """Match exact card contents. Poppler may concatenate the words in a PDF line."""
    summary = result.summary
    score = summary.quscore
    if not isinstance(score, EmailScore) or not summary.interpretation:
        raise RuntimeError("missing email report header assessment")
    if score.rating is None:
        # A provisional subtotal has a number and no letter. Require it on the
        # card itself even if the same number occurs again in the explanation.
        description = summary.quscore_reason or ""
        grade = "Ungraded" if score.score is None else str(score.score)
    else:
        evaluation = summary.interpretation.display.evaluation
        action = document_action(summary, evaluation.recommended_action)
        description = f"RECOMMENDED ACTION {action} {evaluation.hardening}"
        grade = f"{score.score} {score.rating.value}"
    context = f"{score.scope.title()} · {score.status.title()}"
    for field in (f"QUSCORE™ {grade} {context}", description):
        pattern = r" *".join(map(re.escape, field.split()))
        header, occurrences = re.subn(rf"(?<!\S){pattern}(?!\S)", " ", header)
        if not pattern or occurrences != 1:
            raise RuntimeError("missing or ambiguous email report header assessment")
    return header


def _smtp_fields(result: ScanResult) -> tuple[str, ...]:
    """Require each reported algorithm with its own category, including zero."""
    fields = smtp_algorithms(result)
    levels = result.summary.nist_levels
    rows = []
    if group := fields.get("negotiated_group"):
        level = levels.negotiated if levels else None
        rows.append(f"NEGOTIATED KEX {group}" + (f" · NIST {level}" if level is not None else ""))
    if issuer := fields.get("issuer_algorithm"):
        category = fields.get("issuer_level")
        rows.append(f"ISSUER SIGNATURE {issuer}" + (f" · NIST {category}" if category else ""))
    return tuple(rows)


def validate_report_header(result: ScanResult, text: str) -> None:
    """Accept each exact field once, in either column order, without additional grades."""
    header = _remove_assessment(result, report_header(text))
    levels = sorted(result.summary.nist_quantum_security_levels or ())
    inventory = ", ".join(map(str, levels)) or "Unreported"
    fields = (
        f"NIST INVENTORY {inventory}",
        *_smtp_fields(result),
        f"QuReddy Report v{result.scan.scanner_version}",
        f"TARGET {result.target.locator}",
        "READINESS unknown",
    )
    for field in fields:
        header, occurrences = re.subn(rf"(?<!\S){re.escape(field)}(?!\S)", " ", header)
        if occurrences != 1:
            raise RuntimeError("missing or ambiguous email report header")
    # Reject extra verdict text, including the obsolete NIST-based status card.
    if _AUXILIARY.sub("", header).strip():
        raise RuntimeError("unexpected email report header content")


def visible_html_text(html: str) -> str:
    """Extract text from the static converter template without applying report policy."""
    parser = _VisibleText()
    parser.feed(html)
    parser.close()
    return " ".join(parser.parts)


def validate_email_html(result: ScanResult, html: str) -> None:
    """Validate the converted document before writing any text to its destination."""
    validate_report_header(result, visible_html_text(html))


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
    validate_report_header(result, text)
