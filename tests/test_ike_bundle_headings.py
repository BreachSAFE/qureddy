# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Rich4 sections follow the evidence in each IKE bundle (#1455)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from scripts.validate_output_bundle import validate_bundle

from qureddy.cli._render import _render_bundle
from qureddy.core.targets import parse_ike_target
from qureddy.scanners.ike.scanner import scan_ike
from tests.test_ike_scanner import _tool

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult

_TARGET = "127.0.0.1"
_OBSERVED = "Observed cryptography"
_UNAVAILABLE = "Not observed / unavailable"


@pytest.fixture(scope="module")
def silent(tmp_path_factory: pytest.TempPathFactory) -> ScanResult:
    """Run the IKE adapter against a silent local executable."""
    binary = _tool(tmp_path_factory.mktemp("ike-silent"))
    return scan_ike(parse_ike_target(_TARGET), binary_name=binary)


@pytest.fixture(scope="module")
def answered(tmp_path_factory: pytest.TempPathFactory) -> ScanResult:
    output = "Handshake returned (1 transforms) Encr=AES KeyLength=256 Group=14:modp2048"
    binary = _tool(tmp_path_factory.mktemp("ike-answered"), output)
    return scan_ike(parse_ike_target(_TARGET), binary_name=binary)


def test_silent_ike_bundle_preserves_unavailable_evidence(
    tmp_path: Path, silent: ScanResult
) -> None:
    _render_bundle(silent, tmp_path, reproducible=True, compact=False)
    rich = (tmp_path / "scan.rich.txt").read_text()
    assert _UNAVAILABLE in rich
    assert _OBSERVED not in rich
    assert "status=no_response" in validate_bundle(tmp_path, "ike", _TARGET)
    (tmp_path / "scan.rich.txt").write_text(rich.replace(_UNAVAILABLE, _OBSERVED))
    with pytest.raises(ValueError, match=f"Rich4 output missing sections: {_UNAVAILABLE}"):
        validate_bundle(tmp_path, "ike", _TARGET)


def test_no_evidence_requires_neither_heading(tmp_path: Path, silent: ScanResult) -> None:
    empty = silent.model_copy(update={"evidence": ()})
    _render_bundle(empty, tmp_path, reproducible=True, compact=False)
    assert "evidence=0" in validate_bundle(tmp_path, "ike", _TARGET)


def test_responding_ike_requires_observed_heading(tmp_path: Path, answered: ScanResult) -> None:
    _render_bundle(answered, tmp_path, reproducible=True, compact=False)
    assert "status=completed" in validate_bundle(tmp_path, "ike", _TARGET)
    path = tmp_path / "scan.rich.txt"
    path.write_text(path.read_text().replace(_OBSERVED, "Missing heading"))
    with pytest.raises(ValueError, match=f"Rich4 output missing sections: {_OBSERVED}"):
        validate_bundle(tmp_path, "ike", _TARGET)


@pytest.mark.parametrize("filename", ["scan.rich.txt", "scan.rich4.txt"])
@pytest.mark.parametrize("heading", [_OBSERVED, _UNAVAILABLE])
def test_mixed_bundle_requires_both_headings(
    tmp_path: Path, silent: ScanResult, answered: ScanResult, filename: str, heading: str
) -> None:
    """A passing mode and an unanswered mode each require their own section."""
    mixed = answered.model_copy(update={"evidence": (*answered.evidence, silent.evidence[0])})
    _render_bundle(mixed, tmp_path, reproducible=True, compact=False)
    assert "status=completed" in validate_bundle(tmp_path, "ike", _TARGET)
    rich = (tmp_path / "scan.rich.txt").read_text()
    assert _OBSERVED in rich
    assert _UNAVAILABLE in rich
    (tmp_path / filename).write_text(rich.replace(heading, f"Incidental mention of {heading}"))
    with pytest.raises(ValueError, match=f"Rich4 output missing sections: {heading}"):
        validate_bundle(tmp_path, "ike", _TARGET)


@pytest.mark.parametrize("evidence", [None, [{}], [None], [{"observation_type": "unknown"}]])
def test_bad_evidence_cannot_suppress_a_heading(
    tmp_path: Path, silent: ScanResult, evidence: object
) -> None:
    _render_bundle(silent, tmp_path, reproducible=True, compact=False)
    path = tmp_path / "scan.json"
    canonical = json.loads(path.read_text())
    canonical["evidence"] = evidence
    path.write_text(json.dumps(canonical))
    with pytest.raises(ValueError, match=r"scan\.json: .*evidence"):
        validate_bundle(tmp_path, "ike", _TARGET)
