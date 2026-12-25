# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Architecture boundaries for output and common posture layers."""

from __future__ import annotations

import ast
from pathlib import Path

OUTPUT_ROOT = Path(__file__).parents[1] / "src" / "qureddy" / "output"


def _private_scanners(source: str) -> set[str]:
    """Check both import spellings even when a new protocol has no registered command."""
    violations = set()
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, (ast.Import, ast.ImportFrom)):
            continue
        prefix = f"{node.module}." if isinstance(node, ast.ImportFrom) else ""
        for alias in node.names:
            name = prefix + alias.name
            if name.startswith("qureddy.scanners.") and name.split(".")[2] != "common":
                violations.add(name)
    return violations


def test_import_rule_covers_existing_and_future_scanners() -> None:
    assert _private_scanners("from qureddy.scanners.common.rollup import SEVERITY_ORDER") == set()
    assert _private_scanners("import qureddy.scanners.tls as tls") == {"qureddy.scanners.tls"}
    assert _private_scanners("from qureddy.scanners import future") == {"qureddy.scanners.future"}


def test_output_does_not_import_protocol_private_scanners() -> None:
    """Output adapters consume core taxonomy and shared projections only."""
    violations = [
        (str(path.relative_to(OUTPUT_ROOT)), name)
        for path in OUTPUT_ROOT.rglob("*.py")
        for name in _private_scanners(path.read_text(encoding="utf-8"))
    ]
    assert violations == []
