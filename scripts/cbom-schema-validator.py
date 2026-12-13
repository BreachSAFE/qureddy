#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Fail-closed CycloneDX 1.7.2 CBOM conformance gate.

The validator is intentionally offline: ``tests.conformance.harness`` verifies
the SHA-256 digests of the vendored official 1.7.2 schema set before validating
the supplied final-byte document.  Semantic checks then catch dangling refs,
duplicate bom-refs, wrong spec versions, and secret-like material.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tests.conformance.harness import official_errors, semantic_errors  # noqa: E402


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="CycloneDX JSON document to validate")
    return parser


def main() -> int:
    """Validate one CBOM and return 0 only when every gate is clean."""
    args = _parser().parse_args()
    try:
        payload = json.loads(args.input.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        print(f"FAIL input: {error}", file=sys.stderr)
        return 1
    if not isinstance(payload, dict):
        print("FAIL input: CBOM root must be a JSON object", file=sys.stderr)
        return 1

    schema_failures = official_errors(payload)
    semantic_failures = semantic_errors(payload)
    failures = [("schema", item) for item in schema_failures] + [
        ("semantic", item) for item in semantic_failures
    ]
    if failures:
        for category, message in failures:
            print(f"FAIL {category}: {message}")
        return 1
    print("PASS CycloneDX 1.7.2 schema + QuReddy semantic gate")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
