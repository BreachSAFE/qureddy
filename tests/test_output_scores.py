# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""A fresh manifest must never hide contradictions between projections (#1463)."""

from __future__ import annotations

import json
from hashlib import sha256
from pathlib import Path

import pytest
from scripts.validate_output_bundle import validate_bundle

from qureddy.core.quscore import QuScoreResult, ScoreCategory, ScoreFactor
from tests._cbom_fixtures import _build_result
from tests.test_output_conformance import _write_bundle


@pytest.fixture
def scored(tmp_path: Path) -> Path:
    """Generate an actual bundle so the score contract follows the renderers."""
    score = QuScoreResult(
        pq_kex_points=125,
        factors=[ScoreFactor(category=ScoreCategory.PQ_KEX, factor="X25519MLKEM768", points=125)],
        pq_groups_accepted=["X25519MLKEM768"],
    )
    result = _build_result()
    summary = result.summary.model_copy(update={"quscore": score})
    _write_bundle(tmp_path, result.model_copy(update={"summary": summary}))
    return tmp_path


def _replace(path: Path, text: str) -> None:
    """Refresh file metadata to exercise semantic checks independently of integrity."""
    assert text != path.read_text(encoding="utf-8")
    path.write_text(text, encoding="utf-8")
    manifest = path.parent / "manifest.json"
    data = json.loads(manifest.read_bytes())
    entry = next(item for item in data["artifacts"] if item["name"] == path.name)
    entry.update(size=path.stat().st_size, sha256=sha256(path.read_bytes()).hexdigest())
    manifest.write_text(json.dumps(data), encoding="utf-8")


def test_consistent_score(scored: Path) -> None:
    assert "findings=1" in validate_bundle(scored, "tls", "example.com")


@pytest.mark.parametrize("replacement", ["850 (A+)", "425 (A+)", "", "425 (F)\n QuScore 425 (F)"])
def test_rich_score_drift(scored: Path, replacement: str) -> None:
    path = scored / "scan.rich.txt"
    _replace(path, path.read_text().replace("425 (F)", replacement))
    with pytest.raises(ValueError, match=r"Rich.*QuScore"):
        validate_bundle(scored, "tls", "example.com")


@pytest.mark.parametrize("key", ["quscore", "quscore_rating"])
@pytest.mark.parametrize("change", ["changed", "missing", "duplicate"])
def test_cbom_score_drift(scored: Path, key: str, change: str) -> None:
    path = scored / "scan.cdx.json"
    data = json.loads(path.read_bytes())
    props = data["metadata"]["properties"]
    item = next(row for row in props if row["name"] == f"qureddy:scan.{key}")
    if change == "changed":
        item["value"] = "850" if key == "quscore" else "A+"
    elif change == "missing":
        props.remove(item)
    else:
        props.append(item)
    _replace(path, json.dumps(data))
    with pytest.raises(ValueError, match=r"CBOM.*quscore|scan.cdx.json"):
        validate_bundle(scored, "tls", "example.com")


@pytest.mark.parametrize(
    ("field", "value"),
    [("score", 850), ("score", "425"), ("rating", "B"), ("raw_score", 850), ("pq_kex_points", 0)],
)
def test_json_score_drift(scored: Path, field: str, value: object) -> None:
    path = scored / "scan.json"
    data = json.loads(path.read_bytes())
    data["summary"]["quscore"][field] = value
    _replace(path, json.dumps(data))
    with pytest.raises(ValueError, match=r"scan.json"):
        validate_bundle(scored, "tls", "example.com")


def test_json_duplicate_score_cannot_hide_earlier_grade(scored: Path) -> None:
    path = scored / "scan.json"
    _replace(path, path.read_text().replace('"score": 425', '"score": 850, "score": 425'))
    with pytest.raises(ValueError, match="duplicate object member"):
        validate_bundle(scored, "tls", "example.com")


def test_unscored_rich_must_keep_placeholder(tmp_path: Path) -> None:
    _write_bundle(tmp_path)
    path = tmp_path / "scan.rich.txt"
    rows = path.read_text().splitlines(keepends=True)
    _replace(
        path, "".join(line.replace("—", "850 (A+)") if "QuScore" in line else line for line in rows)
    )
    with pytest.raises(ValueError, match=r"Rich.*QuScore"):
        validate_bundle(tmp_path, "tls", "example.com")


def test_equally_rendered_unsupported_score_fails_strict_pass(scored: Path) -> None:
    """The fixture renders identically even when its recorded group changes."""
    path = scored / "scan.json"
    data = json.loads(path.read_bytes())
    for row in data["evidence"]:
        row["negotiated_group"] = None
    _replace(path, json.dumps(data))
    validate_bundle(scored, "tls", "example.com")
    with pytest.raises(ValueError, match=r"unsupported claims.*pq_kex"):
        validate_bundle(scored, "tls", "example.com", check_evidence=True)
