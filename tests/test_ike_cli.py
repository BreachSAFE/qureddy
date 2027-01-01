# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""CLI integration tests for the IKE scanner command."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from qureddy.cli import app
from qureddy.core.models import ScanResult
from tests._cbom_fixtures import _render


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


@pytest.fixture(scope="module")
def vendor_bundle(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Synthetic markers exercise privacy before and beyond the diagnostic excerpt."""
    tmp_path = tmp_path_factory.mktemp("vendor-bundle")
    executable = shutil.which("qureddy", path=str(Path(sys.executable).parent))
    assert executable is not None
    marker = b"private-sample".hex()
    text = (
        "Main Mode Handshake returned (1 transforms) Encr=AES Group=14:modp2048\n"
        f"VID={marker} (private annotation)\n"
        + "padding\n" * 520
        + f"VID=aaBB\nVID={marker}\nVID={marker}-z"
    )
    report = tmp_path / "report"
    process = subprocess.run(  # noqa: S603 - local CLI with an offline text fixture
        [
            executable,
            "scan",
            "ike",
            "127.0.0.1",
            "--ike-scan",
            _tool(tmp_path, text),
            "--no-local-sessions",
            "--output-dir",
            str(report),
            "--deterministic",
            "--json-logs",
            "-vv",
        ],
        env={**os.environ, "QUREDDY_NATIVE_IKE": "0"},
        check=True,
        capture_output=True,
        timeout=20,
    )
    for data in (process.stdout, process.stderr, *(file.read_bytes() for file in report.iterdir())):
        assert marker.encode() not in data
        assert b"private annotation" not in data
    return report


def test_vendor_id_bundle_keeps_only_ordered_lengths(vendor_bundle: Path) -> None:
    report = vendor_bundle
    scan = json.loads((report / "scan.json").read_bytes())
    (mode,) = [row for row in scan["evidence"] if row["evidence_type"] == "ike.mode.responded"]
    assert mode["ike_vendor_id_lengths"] == [14, 2, 14]
    assert all("ike_vendor_id_lengths" not in row for row in scan["evidence"] if row is not mode)
    cbom = json.loads((report / "scan.cdx.json").read_bytes())
    replay = _render(ScanResult.model_validate(scan))
    prefix = "qureddy:ike.ikev1_main.udp.1.vendor_id."
    expected = [
        (prefix + "1.length_octets", "14"),
        (prefix + "2.length_octets", "2"),
        (prefix + "3.length_octets", "14"),
        (prefix + "count", "3"),
    ]
    for projection in (cbom, replay):
        properties = [
            (item["name"], item["value"])
            for item in projection["metadata"]["properties"]
            if ".vendor_id." in item["name"]
        ]
        assert sorted(properties) == expected


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("attempt_number", 2),
        ("ike_exchange_mode", None),
        ("transport", None),
        ("transport", "nat_t"),
        ("probe_result.return_code", 1),
        ("probe_result", None),
        ("probe_identity", None),
        ("protocol_version", "IKEv2"),
    ],
)
def test_replay_requires_a_matching_vendor_id_attempt(
    vendor_bundle: Path, field: str, value: object
) -> None:
    saved = (vendor_bundle / "scan.json").read_bytes()
    ScanResult.model_validate_json(saved)
    document = json.loads(saved)
    (mode,) = [row for row in document["evidence"] if row["evidence_type"] == "ike.mode.responded"]
    if field == "probe_result.return_code":
        mode["probe_result"]["return_code"] = value
    else:
        mode[field] = value
    with pytest.raises(ValidationError, match="Vendor ID lengths require"):
        ScanResult.model_validate_json(json.dumps(document))
