# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Tests for the Rich4 color policy."""

from __future__ import annotations

from qureddy.core.models import Readiness, Severity
from qureddy.output.rich4.styles import (
    nist_level_style,
    observation_style,
    outcome_style,
    protocol_style,
    readiness_style,
    severity_style,
)


def test_readiness_and_severity_styles_keep_alarm_hierarchy() -> None:
    assert readiness_style(Readiness.CLASSICALLY_WEAK) == "bold red"
    assert readiness_style(Readiness.TRANSITIONAL_HYBRID) == "green"
    assert severity_style(Severity.CRITICAL) == "bold red"
    assert severity_style(Severity.INFO) == "dim"


def test_observation_states_have_distinct_semantics() -> None:
    assert observation_style("negotiated") == "bold bright_blue"
    assert observation_style("offered") == "yellow"
    assert observation_style("not_offered") == "dim"
    assert observation_style("no_response") == "red"


def test_tls_versions_are_color_coded_by_age() -> None:
    assert protocol_style("TLSv1.3") == "bold bright_blue"
    assert protocol_style("TLSv1.2") == "yellow"
    assert protocol_style("TLSv1.1") == "red"
    assert protocol_style("TLSv1") == "bold red"
    assert protocol_style("SSH-2.0") == ""


def test_nist_levels_distinguish_classical_and_pqc_categories() -> None:
    assert nist_level_style(0) == "yellow"
    assert nist_level_style(3) == "bold green"
    assert nist_level_style(None) == "dim"


def test_outcome_style_uses_the_shared_readiness_mapping() -> None:
    assert outcome_style(Readiness.QUANTUM_SAFE) == "bold green"
    assert outcome_style(Severity.HIGH) == "red"
