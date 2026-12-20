# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Generated input checks for the OpenSSL ``s_client -brief`` parser (issue #86)."""

from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st

from qureddy.scanners.tls.parse import ParsedNegotiation, parse_brief_output


@settings(max_examples=1000, deadline=None)
@given(st.text(max_size=32), st.text())
def test_tls_parse(expected_group: str, stdout: str) -> None:
    """Drive ``parse_brief_output`` with a generated expected-group and stdout."""
    result = parse_brief_output(stdout, expected_group=expected_group)
    assert isinstance(result, ParsedNegotiation), "parser returned a non-ParsedNegotiation"
