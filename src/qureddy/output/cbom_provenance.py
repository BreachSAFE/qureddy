# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Versioned codec for CycloneDX occurrence provenance in ``additionalContext``."""

from __future__ import annotations

from collections.abc import Iterable
from urllib.parse import unquote

PROVENANCE_GRAMMAR_VERSION = "qureddy.cbom.provenance.v1"
_ESCAPE_TABLE = str.maketrans(
    {
        "%": "%25",
        ";": "%3B",
        "=": "%3D",
        " ": "%20",
        "\r": "%0D",
        "\n": "%0A",
    }
)


def encode_provenance_context(fields: Iterable[tuple[str, str]]) -> str:
    """Encode deterministic provenance fields for a CycloneDX 1.7 occurrence."""
    pairs = [("grammar_version", PROVENANCE_GRAMMAR_VERSION), *fields]
    return "; ".join(f"{key}={value.translate(_ESCAPE_TABLE)}" for key, value in pairs)


def parse_provenance_context(context: str) -> dict[str, str]:
    """Parse versioned or legacy QuReddy occurrence provenance."""
    tokens = context.split("; ")
    versioned = tokens[:1] == [f"grammar_version={PROVENANCE_GRAMMAR_VERSION}"]
    fields: dict[str, str] = {}
    for token in tokens:
        key, separator, value = token.partition("=")
        if not separator:
            continue
        fields[key] = unquote(value) if versioned else value
    return fields
