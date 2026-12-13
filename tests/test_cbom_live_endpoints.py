# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Opt-in live CBOM regression checks through the installed ``qureddy`` CLI."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.conformance.harness import official_errors, semantic_errors


@pytest.mark.live
@pytest.mark.parametrize("target", ["rc4.badssl.com", "google.com"])
def test_live_cli_cbom_is_cyclonedx_1_7_2(target: str, tmp_path: Path) -> None:
    """Run a real Qureddy CLI scan and gate the emitted final bytes."""
    if os.environ.get("QUREDDY_RUN_LIVE_CBOM") != "1":
        pytest.skip("set QUREDDY_RUN_LIVE_CBOM=1 to run network regression scans")
    cli = shutil.which("qureddy")
    if cli is None:
        pytest.fail("the live regression must invoke the installed qureddy CLI")

    artifact = tmp_path / f"{target}.cdx.json"
    command = [
        cli,
        "scan",
        "tls",
        target,
        "--format",
        "cbom",
        "--output",
        str(artifact),
        "--timeout",
        "15",
        "--quiet",
    ]
    if target == "rc4.badssl.com":
        command.append("--skip-legacy-openssl")
    completed = subprocess.run(  # noqa: S603 - executable is resolved from PATH above.
        command,
        check=False,
        capture_output=True,
        text=True,
        timeout=180,
        env={**os.environ, "NO_COLOR": "1"},
    )
    assert completed.returncode in {0, 2}, completed.stderr
    payload = json.loads(artifact.read_text(encoding="utf-8"))
    assert payload["bomFormat"] == "CycloneDX"
    assert payload["specVersion"] == "1.7"
    assert not official_errors(payload)
    assert not semantic_errors(payload)
