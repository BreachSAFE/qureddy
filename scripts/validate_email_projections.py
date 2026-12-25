# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Compare the delivery fixture's event and CBOM evidence fields to its native JSON."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

type Record = dict[str, Any]


def check(condition: bool, path: Path, message: str) -> None:
    """Keep all checks active under python -O and name the broken projection."""
    if not condition:
        raise ValueError(f"{path.name}: {message}")


def _event_metadata(path: Path, event: Record) -> tuple[Record, str]:
    """Only Nuclei puts its namespaced metadata at the top level."""
    if path.suffix == ".nuclei":
        meta, prefix = event.get("meta"), "qureddy:"
    else:
        info = event.get("info")
        if not isinstance(info, dict):
            raise ValueError(f"{path.name}: missing event info")
        meta, prefix = info.get("metadata"), ""
    if not isinstance(meta, dict):
        raise ValueError(f"{path.name}: missing event metadata")
    return meta, prefix


def event_link(
    path: Path, event: Record, findings: dict[str, Record], scan: Record, run: str | None
) -> tuple[str, str, tuple[str, ...]]:
    """Stable hashes must agree with the importer's visible rule and target as well."""
    meta, prefix = _event_metadata(path, event)
    digest = meta.get(prefix + "finding_hash")
    if not isinstance(digest, str) or digest not in findings:
        raise ValueError(f"{path.name}: unrecognized finding hash")
    finding = findings[digest]
    rule = finding["rule_id"]
    template = f"{rule}:{digest}" if prefix else rule
    check(event.get("template-id") == template, path, "wrong template-id")
    target = scan["target"]
    check(event.get("host") == event.get("matched-at") == target["host"], path, "wrong event host")
    check(event.get("url") == target["locator"], path, "wrong event URL")
    if not prefix:
        check(event.get("finding_hash") == digest, path, "inconsistent finding hash")
        check(bool(run) and meta.get("scan_id") == run, path, "event and summary scan IDs differ")
    check(meta.get(prefix + "readiness") == "unknown", path, "unexpected readiness")
    check(
        meta.get(prefix + "dkim") == finding.get("dkim"), path, "DKIM assessment differs from JSON"
    )
    refs = meta.get(prefix + "evidence_ids")
    if not isinstance(refs, list):
        raise ValueError(f"{path.name}: missing evidence IDs")
    return digest, meta.get(prefix + "finding_id", ""), tuple(refs)


def _without_nulls(value: Any) -> Any:
    """CBOM omits unset values in the saved signature and delivery records."""
    if isinstance(value, dict):
        return {k: _without_nulls(v) for k, v in value.items() if v is not None}
    if isinstance(value, list):
        return [_without_nulls(v) for v in value]
    return value


def _expected_evidence(evidence: list[Record]) -> Record:
    """The fixture has one signature and one delivery. Contact addresses stay out of CBOM."""
    expected: Record = {}
    for index, item in enumerate(evidence):
        key = f"qureddy:email.evidence/{index:04d}"
        expected[f"{key}.id"] = item["id"]
        data = _without_nulls(item["email"])
        if "signature_algorithm" in data:
            expected[f"{key}.source"] = item["source"]
            expected[f"{key}.dkim"] = data
        else:
            data.pop("contacts", None)
            expected[f"{key}.context"] = data
    return expected


def _property_value(path: Path, name: str, value: Any) -> Any:
    """Compare JSON-valued metadata without relying on its key order or whitespace."""
    if not name.endswith((".context", ".dkim")):
        return value
    try:
        return json.loads(value)
    except (TypeError, json.JSONDecodeError) as exc:
        raise ValueError(f"{path.name}: invalid {name}") from exc


def check_cbom_evidence(path: Path, properties: list[Record], evidence: list[Record]) -> None:
    """Require every indexed ID to remain paired with its own redacted observation."""
    expected = _expected_evidence(evidence)
    for prop in properties:
        name = prop["name"]
        if not name.startswith("qureddy:email."):
            continue
        check(name in expected, path, f"unexpected or duplicate {name}")
        value = _property_value(path, name, prop.get("value"))
        check(value == expected.pop(name), path, f"evidence mismatch for {name}")
    check(not expected, path, f"missing evidence properties {sorted(expected)}")
