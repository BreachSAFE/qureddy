# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Shared Rich4 styles and safe display values."""

from __future__ import annotations

from rich.text import Text

from qureddy.core.models import Readiness, Severity
from qureddy.core.vocabulary import (
    AxisStatus,
    CoverageState,
    HndlExposure,
    HygieneStatus,
    PqcSupport,
)


def value(value: object | None) -> str:
    """Render optional enum/scalar values with one missing marker."""
    if value is None:
        return "—"
    return getattr(value, "value", str(value))


def styled(value_: object | None, style: str | None = None) -> Text:
    """Render a scalar as escaped Rich text."""
    if isinstance(value_, Text):
        return value_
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
        "negotiated": "bold bright_blue",
        "observed": "cyan",
        "offered": "yellow",
        "not_offered": "dim",
        "not_testable": "yellow",
        "no_response": "red",
        "inferred": "magenta",
    }.get(state, "dim")


def protocol_style(protocol: object | None) -> str:
    """Color TLS versions by protocol age; leave other protocols neutral."""
    protocol_value = value(protocol).lower()
    return {
        "tlsv1": "bold red",
        "tlsv1.1": "red",
        "tlsv1.2": "yellow",
        "tlsv1.3": "bold bright_blue",
    }.get(protocol_value, "")


def outcome_style(value_: object | None) -> str:
    """Color canonical outcome values by their meaning, not by field position."""
    if isinstance(value_, Readiness):
        return readiness_style(value_)
    if isinstance(value_, Severity):
        return severity_style(value_)
    if isinstance(value_, HndlExposure):
        return {
            HndlExposure.PROTECTED: "bold green",
            HndlExposure.PROTECTED_DEFEASIBLE: "yellow",
            HndlExposure.AT_RISK: "bold red",
            HndlExposure.UNKNOWN: "dim",
        }[value_]
    if isinstance(value_, PqcSupport):
        return {
            PqcSupport.HYBRID_OBSERVED: "bold green",
            PqcSupport.PURE_PQ_OBSERVED: "bold green",
            PqcSupport.CLASSICAL_ONLY_OBSERVED: "yellow",
            PqcSupport.UNKNOWN: "dim",
            PqcSupport.NOT_TESTABLE: "yellow",
        }[value_]
    if isinstance(value_, (AxisStatus, HygieneStatus)):
        return {
            "hybrid": "bold green",
            "pure_pq": "bold green",
            "acceptable": "green",
            "ok": "green",
            "classical": "yellow",
            "action_needed": "yellow",
            "weak": "bold red",
            "unknown": "dim",
            "not_testable": "yellow",
            "not_applicable": "dim",
        }.get(value_.value, "dim")
    return ""


def nist_level_style(level: int | None) -> str:
    """Distinguish no PQ category from an established NIST category."""
    if level is None:
        return "dim"
    return "yellow" if level == 0 else "bold green"
