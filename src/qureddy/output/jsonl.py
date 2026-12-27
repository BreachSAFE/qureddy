# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Osmedeus/nuclei-compatible JSONL output adapter.

ScanResult.findings ──▶ Nuclei-shaped finding record ──▶ stdout JSONL
                              ├─▶ info.classification.cwe-id
                              └─▶ info.metadata.cwe_ids
ScanResult.summary  ────────────────────────────────────▶ trailing summary record
"""

from __future__ import annotations

import json
import sys
from typing import IO, TYPE_CHECKING

from qureddy.output.index import build_index
from qureddy.output.jsonl_finding import finding_record
from qureddy.output.jsonl_summary import summary_record
from qureddy.output.tls13_suites import tls13_suite_rows

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult


def render_jsonl(
    result: ScanResult, stream: IO[str] | None = None, *, include_summary: bool = True
) -> None:
    """Emit one compact, deterministic JSON object per finding.

    The documented ``jsonl`` projection includes a trailing canonical summary.
    Strict Nuclei consumers use ``--format nuclei`` and the typed Nuclei adapter,
    which never emits a summary record (#1311).
    """
    target = stream if stream is not None else sys.stdout
    index = build_index(result)
    records = [finding_record(result, finding, index=index) for finding in result.findings]
    for record in sorted(records, key=lambda r: r.get("finding_hash", "")):
        json.dump(record, target, ensure_ascii=True, separators=(",", ":"))
        target.write("\n")
    _write_suite_rows(result, target)
    if include_summary:
        json.dump(summary_record(result), target, ensure_ascii=True, separators=(",", ":"))
        target.write("\n")


def _write_suite_rows(result: ScanResult, target: IO[str]) -> None:
    """Write explicit TLS 1.3 suite observations as JSONL records."""
    for suite in tls13_suite_rows(result):
        json.dump(
            {"type": "tls13_ciphersuite", **suite},
            target,
            ensure_ascii=True,
            separators=(",", ":"),
        )
        target.write("\n")
