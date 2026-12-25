# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved email with no receiver report → one scoped assessment → JSON, JSONL and Rich."""

from __future__ import annotations

import json
from io import StringIO
from pathlib import Path

import pytest

from qureddy.output.jsonl_summary import summary_record
from qureddy.output.rich4 import render_rich4
from qureddy.scanners.email.report import import_email

_MAIL = Path(__file__).parent / "fixtures/email"
_UNKNOWN = "Receiver authentication and disposition are unknown."


def _receipt(tmp_path: Path, outcome: str) -> Path:
    if outcome == "message":
        return _MAIL / "delivery.eml"
    raw = json.loads((_MAIL / "delivery.json").read_bytes())
    local = raw["local"]
    del local["policy"]
    session = local["transport"]
    if outcome != "encrypted":
        for name in ("tls", "cipher", "group"):
            del session[name]
        session["outcome"] = outcome
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps(raw), encoding="utf-8")
    return path


@pytest.mark.parametrize(
    "outcome",
    ["encrypted", "plaintext", "starttls_unavailable", "starttls_failed", "unknown", "message"],
)
def test_signature_and_transport_cannot_supply_a_receiver_verdict(
    tmp_path: Path, outcome: str
) -> None:
    """A missing policy block must leave receiver coverage explicit, even with DKIM (#1645)."""
    scan = import_email(None, _receipt(tmp_path, outcome))
    before = scan.model_dump_json()
    posture = json.loads(before)["summary"]["interpretation"]
    summary = summary_record(scan)["interpretation"]
    assert summary["axes"] == posture["axes"]
    assert posture["axes"]["key_exchange"] == ("hybrid" if outcome == "encrypted" else "unknown")
    assert posture["axes"]["authentication"] == "classical"
    assert posture["effective"] == "unknown"
    assert summary["recommended_action"] == posture["recommended_action"]
    if outcome.startswith("starttls_"):
        assert "Delivery after this attempt is unknown" in summary["headline"]
        assert "plaintext" not in summary["headline"].lower()
    facts = posture["display"]["evaluation"]["observed_facts"]
    assert summary["evaluation"]["observed_facts"] == facts
    assert facts.count(_UNKNOWN) == 1
    output = StringIO()
    render_rich4(scan, output)
    decision = " ".join(output.getvalue().partition("Collectors")[0].split())
    assert decision.count(_UNKNOWN) == 1
    assert scan.model_dump_json() == before
