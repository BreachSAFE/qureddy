# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Validate the serialized native contract and its visible score (#1463)."""

from __future__ import annotations

from typing import Any

from jsonschema import Draft202012Validator

from qureddy.core.models import ScanResult
from qureddy.core.quscore import QUSCORE_MIN, QuScoreResult

_NATIVE_SCHEMA = ScanResult.model_json_schema(mode="serialization")
# render_json adds these derived rows after serialization. The existing JSONL
# parity check also verifies their identities against the original evidence.
_NATIVE_SCHEMA["properties"]["tls13_ciphersuites"] = {"type": "array", "items": {"type": "object"}}
_NATIVE = Draft202012Validator(_NATIVE_SCHEMA)


def validate_native(document: dict[str, Any]) -> None:
    """Reject malformed native output before comparing it to any other file."""
    if document.get("schema_version") != _NATIVE_SCHEMA["properties"]["schema_version"]["default"]:
        raise ValueError("scan.json: unexpected schema_version")
    error = next(_NATIVE.iter_errors(document), None)
    if error is not None:
        # Avoid echoing untrusted contents or evidence excerpts into CI logs.
        raise ValueError(f"scan.json: {error.json_path} violates {error.validator}")
    score = document["summary"].get("quscore")
    if score is None:
        return
    # Reconstruct only arithmetic and grade. Re-running calculate_quscore on
    # the input would reproduce the very attribution bugs we want to catch.
    model = QuScoreResult.model_validate(score)
    if model.model_dump(mode="json") != score:
        raise ValueError("scan.json: inconsistent QuScore breakdown, total or grade")
    if QUSCORE_MIN + sum(factor.points for factor in model.factors) != model.raw_score:
        raise ValueError("scan.json: QuScore factors do not add up")


def validate_rich_score(text: str, score: dict[str, Any] | None) -> None:
    """Match a single complete Rich4 assessment row, including the unscored case."""
    rows = [line.split() for line in text.splitlines() if line.lstrip().startswith("QuScore")]
    expected = ["—"] if score is None else [str(score["score"]), f"({score['rating']})"]
    if rows != [["QuScore", *expected]]:
        raise ValueError("Rich4: missing, duplicate or inconsistent QuScore row")
