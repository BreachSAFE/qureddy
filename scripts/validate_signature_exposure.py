# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Public evidence → signature assessment → JSON, SARIF and stable CBOM references."""

from __future__ import annotations

from typing import Any

from scripts.bundle_json import read_object, same_json

from qureddy.core.models import Evidence
from qureddy.core.signature_exposure import assess_signatures

type _Row = dict[str, Any]
_PROPERTY = "qureddy:scan.signature_exposure"


def _public_evidence(row: object) -> Evidence:
    """The computed certificate is output-only. Its issuer algorithm is on the evidence."""
    if not isinstance(row, dict):
        raise ValueError("scan.json: invalid signature evidence")
    public = row.copy()
    public.pop("certificate", None)
    try:
        return Evidence.model_validate(public)
    except ValueError as exc:
        raise ValueError("scan.json: invalid signature evidence") from exc


def _check_rows(source: str, fields: _Row, name: str, expected: list[_Row]) -> None:
    """No observation means the field must be absent, including on ungraded runs."""
    if (name in fields) != bool(expected) or not same_json(fields.get(name, []), expected):
        raise ValueError(f"{source}: signature_exposure differs from evidence")


def validate_sarif_signatures(run: _Row, summary: _Row) -> None:
    """Check the run property even if there are no per-finding SARIF results."""
    fields = run.get("properties", {})
    if not isinstance(fields, dict):
        raise ValueError("SARIF run properties must be an object")
    _check_rows(
        "SARIF", fields, "qureddy:signature_exposure", summary.get("signature_exposure", [])
    )


def _cbom_rows(cbom: _Row, source: str) -> _Row:
    """Keep repeated metadata properties visible until their multiplicity is checked."""
    properties = cbom.get("metadata", {}).get("properties", [])
    values = [p.get("value") for p in properties if p.get("name") == _PROPERTY]
    if not values:
        return {}
    if len(values) != 1 or not isinstance(values[0], str):
        raise ValueError(f"{source}: invalid or duplicate {_PROPERTY}")
    # Wrap the array so the bundle decoder rejects duplicate fields inside each observation.
    return read_object(f'{{"rows":{values[0]}}}', f"{source}: {_PROPERTY}")


def validate_signature_exposure(
    cbom: _Row, canonical: _Row, *, source: str = "scan.cdx.json"
) -> None:
    """Reject a missing or altered assessment even if all exports agree with a bad summary."""
    rows = canonical.get("evidence")
    if not isinstance(rows, list):
        raise ValueError("scan.json: invalid signature evidence")
    evidence = tuple(_public_evidence(row) for row in rows)
    refs = {row.id: f"evidence/{index:04d}" for index, row in enumerate(evidence)}
    if len(refs) != len(evidence) or "" in refs:
        raise ValueError("scan.json: ambiguous signature evidence IDs")
    expected = [row.model_dump(mode="json") for row in assess_signatures(evidence)]
    _check_rows("scan.json", canonical["summary"], "signature_exposure", expected)
    for row in expected:
        row["evidence_id"] = refs[row["evidence_id"]]
    if not same_json(_cbom_rows(cbom, source), {"rows": expected} if expected else {}):
        raise ValueError(f"{source}: signature_exposure differs from scan.json")
