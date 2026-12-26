# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Keep integrity checks valid on disposable copies to isolate semantic failures."""

from __future__ import annotations

import json
import subprocess
import sys
from hashlib import sha256
from pathlib import Path

_VALIDATOR = Path(__file__).resolve().parents[2] / "scripts" / "validate_output_bundle.py"


def rehash(path: Path) -> None:
    """Update only the changed artifact in the manifest."""
    manifest = path.parent / "manifest.json"
    data = json.loads(manifest.read_bytes())
    (entry,) = (item for item in data["artifacts"] if item["name"] == path.name)
    raw = path.read_bytes()
    entry.update(size=len(raw), sha256=sha256(raw).hexdigest())
    manifest.write_text(json.dumps(data), encoding="utf-8")


def check_bundle(bundle: Path) -> subprocess.CompletedProcess[str]:
    """Exercise the same validator entry point and exit status as an operator."""
    scan = json.loads((bundle / "scan.json").read_bytes())
    return subprocess.run(  # noqa: S603 -- current interpreter and local script, fixed argv.
        [
            sys.executable,
            str(_VALIDATOR),
            "--run-dir",
            str(bundle),
            "--scanner",
            scan["scan"]["scanner_name"],
            "--target",
            scan["target"]["original_input"],
        ],
        check=False,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=30,
    )
