# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Generated input checks for ``parse_ssh_target`` (issue #86, #37)."""

from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st

from qureddy.core.errors import TargetParseError
from qureddy.core.targets import parse_ssh_target


@settings(max_examples=1000, deadline=None)
@given(st.text())
def test_ssh_target(raw: str) -> None:
    """Drive ``parse_ssh_target`` with one generated input string."""
    try:
        target = parse_ssh_target(raw)
    except TargetParseError:
        return
    assert target.host, "parse_ssh_target returned a target with an empty host"
    assert target.locator.startswith("ssh://"), "unexpected SSH locator scheme"
