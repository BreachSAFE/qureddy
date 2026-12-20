#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Enforce QuReddy's Python file, function, and class size ceilings."""

from __future__ import annotations

import ast
import os
import sys
from pathlib import Path

FILE_CEILING = 400
FUNCTION_CEILING = 50
CLASS_CEILING = 200
FILE_REARCHITECTURE_CEILING = 300
CLASS_REARCHITECTURE_CEILING = 100
SOURCE_ROOT = Path(__file__).resolve().parents[1] / "src" / "qureddy"


def _docstring_range(node: ast.AST) -> range:
    body = getattr(node, "body", [])
    if (
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    ):
        end_lineno = body[0].end_lineno or body[0].lineno
        return range(body[0].lineno, end_lineno + 1)
    return range(0)


def _logical_line_count(lines: list[str], node: ast.AST) -> int:
    start = getattr(node, "lineno", 1)
    end = getattr(node, "end_lineno", len(lines))
    docstring_lines = _docstring_range(node)
    return sum(
        1
        for number, line in enumerate(lines[start - 1 : end], start=start)
        if line.strip() and number not in docstring_lines
    )


def findings(source_root: Path = SOURCE_ROOT) -> tuple[list[str], list[str]]:
    """Return hard-ceiling failures and early rearchitecture warnings."""
    failures: list[str] = []
    warnings: list[str] = []

    def record(
        path: Path,
        label: str,
        count: int,
        ceiling: int,
        *,
        review_ceiling: int | None = None,
    ) -> None:
        message = f"{path}{label}: {count} lines"
        if count > ceiling:
            failures.append(f"{message} exceeds {ceiling}")
        elif review_ceiling is not None and count >= review_ceiling:
            warnings.append(
                f"{message} reached review threshold {review_ceiling} "
                f"(hard ceiling {ceiling}); "
                "rearchitecture review required"
            )

    for path in sorted(source_root.rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        lines = source.splitlines()
        tree = ast.parse(source)
        line_count = _logical_line_count(lines, tree)
        relative = path.relative_to(source_root.parent.parent)
        record(
            relative,
            "",
            line_count,
            FILE_CEILING,
            review_ceiling=FILE_REARCHITECTURE_CEILING,
        )
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                limit = FUNCTION_CEILING
                review_ceiling = None
            elif isinstance(node, ast.ClassDef):
                limit = CLASS_CEILING
                review_ceiling = CLASS_REARCHITECTURE_CEILING
            else:
                continue
            logical_lines = _logical_line_count(lines, node)
            record(
                relative,
                f":{node.lineno} {node.name}",
                logical_lines,
                limit,
                review_ceiling=review_ceiling,
            )
    return failures, warnings


def violations(source_root: Path = SOURCE_ROOT) -> list[str]:
    """Return stable descriptions of source-size ceiling breaches."""
    failures, _ = findings(source_root)
    return failures


def main() -> int:
    """Print policy results and return nonzero on any hard-ceiling breach."""
    failures, warnings = findings()
    if warnings:
        print("File/function/class size policy warnings:", file=sys.stderr)
        for warning in warnings:
            print(f"  {warning}", file=sys.stderr)
            if os.environ.get("GITHUB_ACTIONS") == "true":
                path, _, message = warning.partition(":")
                print(f"::warning file={path}::{message.lstrip()}")
    if failures:
        print("File/function/class size policy failed:", file=sys.stderr)
        for failure in failures:
            print(f"  {failure}", file=sys.stderr)
        return 1
    print("File/function/class size policy: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
