# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Cross-format parity for the canonical posture and severity payload."""

from __future__ import annotations

import io
import json

import pytest

from qureddy.core.models import Readiness, Severity
from qureddy.output.cbom import render_cbom
from qureddy.output.json import render_json
from qureddy.output.jsonl import render_jsonl
from qureddy.output.nuclei_jsonl import nuclei_event
from qureddy.output.rich4 import render_rich4
from tests._cbom_fixtures import _build_result

_STATES = (
    (Readiness.CLASSICALLY_WEAK, Severity.HIGH, "Classically Weak: REVIEW"),
    (Readiness.TRANSITIONAL_HYBRID, Severity.INFO, "Hybrid: OK"),
    (Readiness.QUANTUM_VULNERABLE, Severity.LOW, "Quantum Vulnerable: REVIEW"),
    (Readiness.UNKNOWN, Severity.INFO, "Unknown: REVIEW"),
    (Readiness.NOT_APPLICABLE, Severity.INFO, "Not applicable"),
)


@pytest.mark.parametrize(("readiness", "severity", "rich_label"), _STATES)
def test_posture_and_severity_are_projected_without_renderer_reinterpretation(
    readiness: Readiness, severity: Severity, rich_label: str
) -> None:
    """The five canonical states retain the same values in every projection."""
    base = _build_result()
    finding = base.findings[0].model_copy(update={"readiness": readiness, "severity": severity})
    result = base.model_copy(
        update={
            "findings": (finding,),
            "summary": base.summary.model_copy(
                update={"readiness": readiness, "highest_severity": severity}
            ),
        }
    )

    json_stream = io.StringIO()
    render_json(result, json_stream)
    document = json.loads(json_stream.getvalue())
    assert document["summary"]["readiness"] == readiness.value
    assert document["summary"]["highest_severity"] == severity.value
    assert document["findings"][0]["readiness"] == readiness.value
    assert document["findings"][0]["severity"] == severity.value

    jsonl_stream = io.StringIO()
    render_jsonl(result, jsonl_stream)
    records = [json.loads(line) for line in jsonl_stream.getvalue().splitlines()]
    finding_record = next(record for record in records if record.get("type") != "scan_summary")
    summary_record = records[-1]
    assert summary_record["readiness"] == readiness.value
    assert summary_record["highest_severity"] == severity.value
    assert finding_record["info"]["severity"] == severity.value
    assert finding_record["info"]["metadata"]["readiness"] == readiness.value

    nuclei = nuclei_event(result, finding)
    assert nuclei.info.severity == severity.value
    assert nuclei.meta is not None
    assert nuclei.meta["qureddy:readiness"] == readiness.value

    rich_stream = io.StringIO()
    render_rich4(result, rich_stream)
    rich = rich_stream.getvalue()
    assert rich_label in rich
    assert severity.value.title() in rich

    cbom_stream = io.StringIO()
    render_cbom(result, cbom_stream, reproducible=True)
    cbom = json.loads(cbom_stream.getvalue())
    metadata = {
        item["name"]: item["value"]
        for item in cbom["metadata"]["properties"]
        if item["name"] in {"qureddy:scan.readiness", "qureddy:scan.highest_severity"}
    }
    assert metadata == {
        "qureddy:scan.readiness": readiness.value,
        "qureddy:scan.highest_severity": severity.value,
    }
    assert any(f"Readiness: {readiness.value}" in item["text"] for item in cbom["annotations"])
