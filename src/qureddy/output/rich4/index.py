# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Canonical identifiers → compact Rich4 table links and certificate headings."""

from __future__ import annotations

import re

_COMPACT_IDENTIFIER_LENGTH = 30


def semantic_ref(prefix: str, value: str | None, fallback: str) -> str:
    """Create a readable label without replacing the canonical ID."""
    text = re.sub(r"[^a-z0-9]+", "-", (value or fallback).lower()).strip("-")
    label = text or "unknown"
    return f"{prefix}-{label}" if prefix else label


def short_identifier(value: str | None) -> str:
    """Keep terminal identifiers readable while preserving their identity shape."""
    if not value:
        return "—"
    if len(value) <= _COMPACT_IDENTIFIER_LENGTH:
        return value
    return f"{value[:18]}…{value[-10:]}"


def certificate_pem_heading(evidence_id: str) -> str:
    """Link findings and the PEM appendix by occurrence, including repeated certificates."""
    return f"Certificate PEM · {short_identifier(evidence_id)}"
