# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""One saved CBOM → original and reversed inventory → checked HTML and PDF files."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from scripts.validate_email_projections import checked_delivery
from scripts.validate_email_reports import _documents

from qureddy.output.document import convert_cbom

_LEVEL = "qureddy:scan.nist_quantum_security_level"


def reverse_levels(raw: bytes) -> bytes:
    """Keep every other property and object in place, including the original scan ID."""
    bom = json.loads(raw)
    props = bom["metadata"]["properties"]
    positions = [i for i, prop in enumerate(props) if prop["name"] == _LEVEL]
    if sorted(props[i]["value"] for i in positions) != ["0", "3"]:
        raise ValueError("expected inventory levels 0 and 3 in the delivery fixture")
    first, last = positions
    props[first], props[last] = props[last], props[first]
    return json.dumps(bom, separators=(",", ":")).encode()


def check_orders(root: Path) -> None:
    """The main script already checked the default reports. Replay identical CBOM bytes."""
    raw = (root / "report.cbom").read_bytes()
    scan = json.loads((root / "report.json").read_bytes())
    result = checked_delivery(root / "report.json", scan)
    score = result.summary.quscore_metadata()
    for label, data in (("original", raw), ("reversed", reverse_levels(raw))):
        folder = root / label
        folder.mkdir(exist_ok=True)
        html = convert_cbom(data, html=True)
        if not html:
            raise ValueError("converter returned no HTML on stdout")
        pdf = convert_cbom(data, html=False)
        (folder / "report.html").write_bytes(html)
        (folder / "report.pdf").write_bytes(pdf)
        _documents(folder, result, save_pdf_text=True)
        print(
            f"PASS  {label} property order in HTML and PDF. "
            f"Saved {score['quscore_scope']} {score['quscore']} ({score['quscore_rating']}). "
            "Domain readiness unknown. No domain grade. Inventory 0, 3."
        )


if __name__ == "__main__":
    try:
        check_orders(Path(sys.argv[1]))
    except (OSError, RuntimeError, ValueError, KeyError, TypeError) as error:
        print(f"FAIL  Email report order check (#1590) {error}", file=sys.stderr)
        sys.exit(1)
