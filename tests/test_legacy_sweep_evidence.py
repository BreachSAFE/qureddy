# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Check the evidence links of legacy TLS findings across sweep outcomes."""

from __future__ import annotations

import json

import pytest

from qureddy.cli._render import _render_projection_files
from qureddy.core.models import ObservationType
from qureddy.scanners.tls._legacy_findings import (
    evidence_from_legacy_result,
    finding_from_legacy_result,
)
from qureddy.scanners.tls.legacy_probe import LegacyProtocolResult
from tests._cbom_fixtures import _build_result

_NEGATIVE = "tls.legacy.protocol_not_offered"


def _sweep(*, incomplete: bool, accepted: tuple[str, ...] = ()) -> LegacyProtocolResult:
    """Model the exact cutoff point independently of the machine's workload."""
    return LegacyProtocolResult(
        protocol_flag="-tls1",
        protocol_version="TLSv1",
        offered=bool(accepted),
        accepted_ciphers=accepted,
        probe_incomplete=incomplete,
    )


def test_empty_timeout_has_no_protocol_finding() -> None:
    asset = _build_result().assets[0]
    sweep = _sweep(incomplete=True)
    evidence = evidence_from_legacy_result(asset, sweep)
    assert evidence.observation_type is ObservationType.NOT_TESTABLE
    assert not finding_from_legacy_result(asset, evidence, sweep)


def test_partial_positive_retains_confirmed_offer() -> None:
    asset = _build_result().assets[0]
    sweep = _sweep(incomplete=True, accepted=("AES128-SHA",))
    evidence = evidence_from_legacy_result(asset, sweep)
    assert evidence.observation_type is ObservationType.OFFERED
    (finding,) = finding_from_legacy_result(asset, evidence, sweep)
    assert finding.rule_id == "tls.legacy.protocol_offered"
    assert finding.evidence_ids == (evidence.id,)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("asset_id", "other"),
        ("protocol_version", "TLSv1.1"),
        ("runtime", "other"),
        ("evidence_type", "tls.legacy.cipher"),
        ("observation_type", ObservationType.NOT_TESTABLE),
    ],
)
def test_negative_requires_matching_protocol_observation(field: str, value: str) -> None:
    asset = _build_result().assets[0]
    sweep = _sweep(incomplete=False)
    evidence = evidence_from_legacy_result(asset, sweep).model_copy(update={field: value})
    assert not finding_from_legacy_result(asset, evidence, sweep)


def test_only_the_completed_runtime_can_claim_absence() -> None:
    result = _build_result()
    asset = result.assets[0]
    timed_out = _sweep(incomplete=True)
    completed = _sweep(incomplete=False)
    unknown = evidence_from_legacy_result(asset, timed_out, runtime="modern")
    negative = evidence_from_legacy_result(asset, completed, runtime="legacy")
    assert negative.observation_type is ObservationType.NOT_OFFERED
    findings = (
        *finding_from_legacy_result(asset, unknown, timed_out, runtime="modern"),
        *finding_from_legacy_result(asset, negative, completed, runtime="legacy"),
    )
    files = _render_projection_files(
        result.model_copy(
            update={
                "evidence": (*result.evidence, unknown, negative),
                "findings": (*result.findings, *findings),
            }
        ),
        reproducible=True,
        compact=False,
    )
    scan = json.loads(files["scan.json"])
    (finding,) = (row for row in scan["findings"] if row["rule_id"] == _NEGATIVE)
    assert finding["runtime"] == "legacy"
    assert finding["evidence_ids"] == [negative.id]
    records = [json.loads(line) for line in files["scan.jsonl"].splitlines()]
    (record,) = (row for row in records if row.get("template-id") == _NEGATIVE)
    assert record["info"]["metadata"]["evidence_ids"] == [negative.id]
    bom = json.loads(files["scan.cdx.json"])
    (annotation,) = (row["text"] for row in bom["annotations"] if _NEGATIVE in row["text"])
    assert "Runtime: legacy" in annotation
    assert "Evidence IDs: evidence/0002" in annotation
    assert files["scan.rich.txt"].count(_NEGATIVE) == 1
    assert files["scan.md"].count(f"rule_id: {_NEGATIVE}") == 1
    assert files["cbom.md"].count(f"Rule ID: {_NEGATIVE}") == 1
