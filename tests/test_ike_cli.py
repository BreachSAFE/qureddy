# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""CLI integration tests for the IKE scanner command."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

from typer.testing import CliRunner

from qureddy.cli import app


def _tool(
    tmp_path: Path,
    output: str = "Handshake returned (1 transforms) Encr=AES KeyLength=256 Group=14:modp2048",
) -> str:
    script = tmp_path / "ike_scan_cli_fixture.py"
    script.write_text(
        "import sys\n"
        "if '--version' in sys.argv:\n"
        "    print('ike-scan 1.9.5')\n"
        "    raise SystemExit\n"
        f"print({output!r})\n"
    )
    if os.name == "nt":
        path = tmp_path / "ike-scan-cli-fixture.cmd"
        path.write_text(f'@"{sys.executable}" "{script}" %*\n')
        return str(path)
    path = tmp_path / "ike-scan-cli-fixture"
    path.write_text(f"#!{sys.executable}\n{script.read_text()}")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return str(path)


def test_cli_runs_real_tool_and_closes_output_file(tmp_path: Path) -> None:
    output = tmp_path / "result.json"
    result = CliRunner().invoke(
        app,
        [
            "scan",
            "ike",
            "127.0.0.1",
            "--ike-scan",
            _tool(tmp_path),
            "--format",
            "json",
            "--output",
            str(output),
            "--source-port",
            "500",
            "--timeout",
            "1",
            "--deterministic",
            "--quiet",
        ],
    )
    assert result.exit_code == 0, result.output
    assert json.loads(output.read_text())["scan"]["status"] == "completed"
    output.rename(tmp_path / "closed.json")


def test_debug_log_pairs_process_exit_with_each_notification(tmp_path: Path) -> None:
    """A successful child process can report a rejection. Keep raw output out of logs."""
    reply = "fixture-only-text Notify message 14 (NO_PROPOSAL_CHOSEN)"
    proc = subprocess.run(  # noqa: S603 - local CLI and a generated fixture, without network I/O
        [
            sys.executable,
            "-m",
            "qureddy",
            "scan",
            "ike",
            "127.0.0.1",
            "--ike-scan",
            _tool(tmp_path, reply),
            "--format",
            "json",
            "-vv",
            "--json-logs",
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=20,
    )
    report = json.loads(proc.stdout)
    assert report["scan"]["status"] == "rejected"
    events = [json.loads(line) for line in proc.stderr.splitlines() if line.startswith("{")]
    completed = [event for event in events if event["event"] == "ike_scan.completed"]
    assert len(completed) == 3
    assert {event["mode"] for event in completed} == {"ikev1_main", "ikev1_aggressive", "ikev2"}
    for event in completed:
        assert event["return_code"] == 0
        assert event["notify_code"] == 14
        assert event["status"] == "rejected"
    assert "fixture-only-text" not in proc.stderr


def test_silent_ike_cli_has_consistent_json_and_cbom_contract(tmp_path: Path) -> None:
    """One scan must reproduce silence in both inventory and the assessment."""
    result = CliRunner().invoke(
        app,
        [
            "scan",
            "ike",
            "127.0.0.1",
            "--ike-scan",
            _tool(tmp_path, ""),
            "--output-dir",
            str(tmp_path / "report"),
            "--quiet",
            "--no-local-sessions",
        ],
    )
    assert result.exit_code == 0, result.output
    data = json.loads((tmp_path / "report/scan.json").read_text())
    cbom = json.loads((tmp_path / "report/scan.cdx.json").read_text())
    props = {p["name"]: p["value"] for p in cbom["metadata"]["properties"]}
    assert data["scan"]["status"] == props["qureddy:scan.status"] == "no_response"
    assert data["summary"]["readiness"] == props["qureddy:scan.readiness"] == "unknown"
    assert data["summary"]["failure_category"] is None
    assert "reject" not in data["summary"]["interpretation"]["headline"].lower()
    assert not cbom.get("components")
    assert {
        row["ike_exchange_mode"]
        for row in data["evidence"]
        if row["evidence_type"] == "ike.mode.no_response"
    } == {"ikev1_main", "ikev1_aggressive", "ikev2"}


def test_cli_maps_missing_tool_to_exit_three() -> None:
    result = CliRunner().invoke(
        app,
        ["scan", "ike", "vpn.example", "--ike-scan", "definitely-missing-ike-scan"],
    )
    assert result.exit_code == 3


def test_cli_maps_invalid_target_to_usage_exit() -> None:
    result = CliRunner().invoke(app, ["scan", "ike", "ike://"])
    assert result.exit_code == 4
    assert "invalid target" in result.output
