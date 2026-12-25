# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Replay one saved CBOM with just the repeated inventory properties reversed."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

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


def _pdf_text(data: bytes) -> bytes:
    """Read the entire replayed PDF independently of the CLI's header check."""
    return subprocess.run(
        ["pdftotext", "-raw", "-", "-"],  # noqa: S607 -- use installed Poppler
        input=data,
        capture_output=True,
        timeout=45,
        check=True,
    ).stdout


def check_orders(root: Path) -> None:
    """The main script already checked the default reports. Replay identical CBOM bytes."""
    raw = (root / "report.cbom").read_bytes()
    scan = json.loads((root / "report.json").read_bytes())
    for label, data in (("original", raw), ("reversed", reverse_levels(raw))):
        folder = root / label
        folder.mkdir(exist_ok=True)
        html = convert_cbom(data, html=True)
        if not html:
            raise ValueError("converter returned no HTML on stdout")
        pdf = convert_cbom(data, html=False)
        text = _pdf_text(pdf)
        (folder / "report.html").write_bytes(html)
        (folder / "report.pdf").write_bytes(pdf)
        (folder / "pdf.txt").write_bytes(text)
        _documents(folder, scan)
        print(f"PASS  {label} property order in HTML and PDF. Unknown, ungraded, inventory 0, 3.")


if __name__ == "__main__":
    try:
        check_orders(Path(sys.argv[1]))
    except (
        OSError,
        RuntimeError,
        ValueError,
        KeyError,
        TypeError,
        subprocess.SubprocessError,
    ) as error:
        print(f"FAIL  Email report order check (#1590) {error}", file=sys.stderr)
        sys.exit(1)
