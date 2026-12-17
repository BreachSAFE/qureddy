# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Shared Rich4 styles and safe display values."""

from __future__ import annotations

from rich.text import Text

from qureddy.core.models import Readiness, Severity
from qureddy.core.vocabulary import CoverageState


def value(value: object | None) -> str:
    """Render optional enum/scalar values with one missing marker."""
    if value is None:
        return "—"
    return getattr(value, "value", str(value))


def styled(value_: object | None, style: str | None = None) -> Text:
    """Render a scalar as escaped Rich text."""
    text = Text(value(value_))
    if style is not None:
        text.stylize(style)
    return text


def severity_style(severity: Severity) -> str:
    """Return the fixed severity color used by every Rich4 table."""
    return {
        Severity.CRITICAL: "bold red",
        Severity.HIGH: "red",
        Severity.MEDIUM: "yellow",
        Severity.LOW: "cyan",
        Severity.INFO: "dim",
    }[severity]


def readiness_style(readiness: Readiness) -> str:
    """Return a stable style for canonical readiness values."""
    return {
        Readiness.QUANTUM_SAFE: "bold green",
        Readiness.TRANSITIONAL_HYBRID: "green",
        Readiness.QUANTUM_VULNERABLE: "yellow",
        Readiness.CLASSICALLY_WEAK: "bold red",
        Readiness.UNKNOWN: "dim",
        Readiness.NOT_APPLICABLE: "dim",
    }[readiness]


def coverage_style(state: CoverageState) -> str:
    """Return a style that makes incomplete lanes visible."""
    return {
        CoverageState.COMPLETE: "green",
        CoverageState.PARTIAL: "yellow",
        CoverageState.FAILED: "bold red",
        CoverageState.NOT_RUN: "dim",
    }[state]


def observation_style(state: str) -> str:
    """Return a stable color for positive versus unavailable evidence."""
    return {
        "negotiated": "bold green",
        "observed": "green",
        "offered": "yellow",
        "not_offered": "dim",
        "not_testable": "yellow",
        "no_response": "red",
    }.get(state, "dim")
