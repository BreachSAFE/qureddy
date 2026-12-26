# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Delivery evidence and scoped assessment → event, SARIF and CBOM parity checks."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from qureddy.core.models import ScanResult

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
    path: Path,
    event: Record,
    findings: dict[str, Record],
    scan: Record,
    run: str | None,
    metadata: Record,
) -> tuple[str, str, tuple[str, ...]]:
    """Stable hashes must agree with the importer's visible rule and target as well."""
    meta, prefix = _event_metadata(path, event)
    _check_grade(path, meta, metadata, prefix)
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


def checked_delivery(path: Path, scan: Record) -> ScanResult:
    """Derive expected exports once from the typed delivery, including computed fields."""
    try:
        result = ScanResult.model_validate(scan)
    except ValueError as exc:
        raise ValueError(f"{path.name}: invalid canonical scan") from exc
    score = result.summary.quscore
    if score is None:
        raise ValueError(f"{path.name}: missing delivery QuScore")
    metadata = result.summary.quscore_metadata()
    check(metadata["quscore_method"] == "email-v2", path, "wrong QuScore method")
    check(metadata["quscore_scope"] == "delivery", path, "wrong QuScore scope")
    check(metadata["quscore_status"] == "limited", path, "missing delivery limitation")
    check(
        "No domain grade" in str(metadata.get("quscore_reason", "")),
        path,
        "missing domain limitation",
    )
    check("quscore" in metadata and "quscore_rating" in metadata, path, "missing delivery grade")
    check(
        score.model_dump(mode="json") == scan["summary"]["quscore"],
        path,
        "inconsistent delivery grade",
    )
    # DKIM and SMTP are independent observations. A valid total cannot repair swapped sources.
    sources = {e.evidence_type: e.id for e in result.evidence}
    signature, session = sources.get("email.dkim.signature"), sources.get("tls.negotiation")
    check(bool(signature) and bool(session), path, "missing DKIM or SMTP evidence")
    # The fixture independently credits From alignment and full-body coverage.
    expected = [("dkim", signature), ("dkim", signature), ("signature", signature)]
    expected.extend((name, session) for name in ("protocol", "cipher", "pq_kex"))
    observed = [(f.category.value, f.source) for f in score.factors]
    check(Counter(observed) == Counter(expected), path, "wrong factor source or count")
    return result


def check_csv_assessment(
    path: Path, row: Record, finding: Record, summary: Record, metadata: Record
) -> None:
    """Check the dedicated grade columns and the tags retained by Prisma importers."""
    check(row["summary_target"] == summary["target"], path, "wrong CSV summary target")
    check(
        row["summary_finding_count"] == str(summary["finding_count"]),
        path,
        "wrong CSV summary finding count",
    )
    check(row["readiness"] == row["summary_readiness"] == "unknown", path, "wrong readiness")
    for column in ("quscore_score", "quscore_rating", "quscore_reason"):
        key = "quscore" if column == "quscore_score" else column
        check(row[column] == str(metadata[key]), path, f"wrong CSV {column}")
    tags = [f"QuScore:{metadata['quscore']}/{metadata['quscore_rating']}"]
    for key in ("quscore_method", "quscore_scope", "quscore_status"):
        tags.append(f"{key}:{metadata[key]}")
    for name in ("smtp_tls_points", "peer_points", "signature_points", "dkim_points"):
        key = f"quscore_{name}"
        if key in metadata:
            tags.append(f"{key}:{metadata[key]}")
    tags.append(f"rule:{finding['rule_id']}")
    if dkim := finding.get("dkim"):
        tags.extend((f"dkim_policy:{dkim['policy']}", f"dkim_verdict:{dkim['verdict']}"))
    tags.append(f"readiness:{finding['readiness']}")
    _, separator, suffix = row["Description"].rpartition(" [")
    check(bool(separator) and suffix == " | ".join(tags) + "]", path, "wrong assessment tags")


def _check_grade(path: Path, fields: Record, metadata: Record, prefix: str = "") -> None:
    """The saved delivery has a single subject, shared by both findings."""
    expected = {prefix + key: value for key, value in metadata.items()}
    actual = {k: v for k, v in fields.items() if k.startswith(prefix + "quscore")}
    check(actual == expected, path, "wrong event QuScore metadata")


def _records(path: Path, values: Any) -> list[Record]:
    if not isinstance(values, list) or not all(isinstance(item, dict) for item in values):
        raise ValueError(f"{path.name}: expected a list of objects")
    return values


def _take_finding(path: Path, remaining: dict[str, Record], uid: Any) -> Record:
    if not isinstance(uid, str) or uid not in remaining:
        raise ValueError(f"{path.name}: unknown or duplicate finding ID")
    return remaining.pop(uid)


def _check_sarif_subject(path: Path, row: Record, target: Record) -> None:
    """The delivery has one portless subject, independent of any saved SMTP peer."""
    locations = _records(path, row.get("locations"))
    check(len(locations) == 1, path, "expected one SARIF location")
    location = locations[0]
    physical = {"artifactLocation": {"uri": target["locator"]}}
    check(location.get("physicalLocation") == physical, path, "wrong SARIF physical location")
    host = target["host"]
    logical = {"name": host, "kind": "endpoint", "fullyQualifiedName": host}
    check(location.get("logicalLocations") == [logical], path, "wrong SARIF logical location")


def check_sarif(path: Path, document: Record, scan: Record, metadata: Record) -> None:
    """Check the run grade independently from the grade on each SARIF result."""
    runs = _records(path, document.get("runs"))
    check(len(runs) == 1, path, "expected one SARIF run")
    run = runs[0]
    expected = {
        "qureddy:target.locator": scan["target"]["locator"],
        "qureddy:assessment": metadata,
        "qureddy:assessment.locator": scan["target"]["locator"],
    }
    if observations := scan["summary"].get("signature_exposure"):
        expected["qureddy:signature_exposure"] = observations
    check(run.get("properties") == expected, path, "wrong run grade or signature exposure")
    remaining = {f["id"]: f for f in scan["findings"]}
    for row in _records(path, run.get("results")):
        fields = row.get("properties")
        if not isinstance(fields, dict):
            raise ValueError(f"{path.name}: missing SARIF properties")
        finding = _take_finding(path, remaining, fields.get("finding_id"))
        _check_sarif_subject(path, row, scan["target"])
        _check_grade(path, fields, metadata)
        check(row.get("ruleId") == finding["rule_id"], path, "wrong rule")
        check(
            row.get("fingerprints") == {"finding_hash": finding["finding_hash"]},
            path,
            "wrong SARIF fingerprint",
        )
        for key in ("finding_hash", "evidence_ids", "readiness"):
            check(fields.get(key) == finding[key], path, f"wrong SARIF {key}")
    check(not remaining, path, "missing SARIF findings")


def check_ocsf(path: Path, events: list[Record], scan: Record, metadata: Record) -> None:
    """OCSF carries the assessment on the resource, once per finding."""
    locator = scan["target"]["locator"]
    remaining = {f["id"]: f for f in scan["findings"]}
    expected = {
        "name": "resources[0].uid",
        "type": "qureddy_assessment",
        "value": locator,
        "data": metadata,
    }
    for event in events:
        info = event.get("finding_info")
        if not isinstance(info, dict):
            raise ValueError(f"{path.name}: missing OCSF finding info")
        finding = _take_finding(path, remaining, info.get("uid"))
        check(info.get("types") == [finding["rule_id"]], path, "wrong OCSF rule")
        resources = _records(path, event.get("resources"))
        check([r.get("uid") for r in resources] == [locator], path, "wrong OCSF resource")
        items = _records(path, event.get("enrichments"))
        grades = [item for item in items if item.get("type") == "qureddy_assessment"]
        check(grades == [expected], path, "wrong OCSF assessment")
        states = [item for item in items if item.get("name") == "readiness"]
        check(len(states) == 1, path, "expected one readiness enrichment")
        check(states[0].get("value") == finding["readiness"], path, "wrong OCSF readiness")
        check(states[0].get("data") == {"readiness": finding["readiness"]}, path, "wrong data")
    check(not remaining, path, "missing OCSF findings")


def check_cbom_grade(path: Path, properties: list[Record], metadata: Record) -> None:
    """CBOM values are strings. Preserve multiplicity so a second grade cannot hide."""
    expected = sorted((f"qureddy:scan.{k}", str(v)) for k, v in metadata.items())
    actual = sorted(
        (item["name"], item["value"])
        for item in properties
        if item["name"].startswith("qureddy:scan.quscore")
    )
    check(actual == expected, path, "wrong CBOM QuScore metadata")


def check_text_grade(path: Path, content: str, metadata: Record) -> None:
    """Check the displayed number and rating together with the subject of the grade."""
    if path.suffix in {".markdown", ".md"}:
        for field in ("score", "rating", "scope", "method"):
            key = "quscore" if field == "score" else f"quscore_{field}"
            expected = f"- quscore.{field}: {metadata[key]}"
            check(expected in content.splitlines(), path, f"wrong Markdown QuScore {field}")
        return
    rows = [" ".join(line.split()) for line in content.splitlines()]
    grades = [row for row in rows if row.startswith("QuScore ")]
    label = f"QuScore {metadata['quscore']} ({metadata['quscore_rating']})"
    check(
        len(grades) == 1 and grades[0].startswith(label) and "delivery" in grades[0].lower(),
        path,
        "wrong Rich delivery grade",
    )


def document_grade_errors(fields: dict[str, list[str]], result: ScanResult) -> list[str]:
    """Identify an incorrect grade or missing scope separately in each visible document."""
    score = result.summary.quscore_metadata()
    number, rating = score["quscore"], score["quscore_rating"]
    errors = []
    # Poppler can join the number and rating or drop spaces between words.
    context = f"{score['quscore_scope']}·{score['quscore_status']}".title()
    observed = [field.replace(" ", "") for field in fields.get("QUSCORE™", [])]
    if observed != [f"{number}{rating}{context}"]:
        errors.append("missing or contradictory delivery grade")
    actions = fields.get("RECOMMENDED ACTION", [])
    scope = "Saved delivery only. No domain grade."
    if len(actions) != 1 or not actions[0].replace(" ", "").startswith(scope.replace(" ", "")):
        errors.append("missing or contradictory delivery scope")
    return errors
