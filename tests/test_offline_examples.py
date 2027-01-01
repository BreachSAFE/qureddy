# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Check public help and compare semantic facts across independent example scans."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from qureddy.cli import app

_ROOT = Path(__file__).resolve().parents[1]
_REPORTS = _ROOT / "tests/artifacts/reports"
_RECEIPT = _ROOT / "tests/fixtures/email/delivery.json"


@pytest.mark.parametrize(
    ("args", "sample"),
    [
        ([], "email/delivery.json"),
        (["scan", "cert"], "certs/ml_dsa_87.pem"),
        (["scan", "cert"], "certs/two_cert_chain.pem"),
        (["scan", "dir"], "certs"),
        (["scan", "email"], "email"),
        (["scan", "dns"], "dns/snapshot.json"),
    ],
)
@pytest.mark.parametrize("in_image", [False, True])
def test_help_uses_paths_available_in_each_distribution(
    args: list[str], sample: str, in_image: bool
) -> None:
    # Click builds these help texts on import. Use the installed entry point in a new process.
    env = {**os.environ, "QUREDDY_DISTRIBUTION": "container" if in_image else "source"}
    run = subprocess.run(  # noqa: S603 - fixed interpreter and literal help arguments.
        [sys.executable, "-m", "qureddy", *args, "--help"],
        capture_output=True,
        text=True,
        check=True,
        env=env,
        timeout=30,
    )
    root = "/tests/artifacts" if in_image else "tests/fixtures"
    assert f"{root}/{sample}" in run.stdout
    if sample.startswith("certs/") or not args:
        guide = (
            "The image includes OpenSSL at /opt/openssl/bin/openssl."
            if in_image
            else "Set QUREDDY_OPENSSL to the absolute path shown by qureddy capabilities."
        )
        assert guide in " ".join(run.stdout.split())
        assert "command -v openssl" not in run.stdout
    if args == ["scan", "email"]:
        assert "tests/artifacts/reports" in run.stdout
        assert "625" in run.stdout
        assert "delivery-key.txt" in run.stdout
        assert "arc.eml" in run.stdout
        for fmt in ("html", "pdf", "csv", "cbom", "nuclei", "sarif", "ocsf"):
            assert f"--format {fmt}" in run.stdout


@pytest.mark.parametrize(
    ("fmt", "name"),
    [("json", "delivery.json"), ("cbom", "delivery.cdx.json"), ("sarif", "delivery.sarif")],
)
def test_example_reports_replay_from_the_public_receipt(fmt: str, name: str) -> None:
    args = ["scan", "email", str(_RECEIPT), "--offline", "--format", fmt]
    run = CliRunner().invoke(app, args)
    assert run.exit_code == 0, run.output
    fresh = json.loads(run.stdout)
    saved = json.loads((_REPORTS / name).read_bytes())
    if fmt == "json":
        for doc in (saved, fresh):
            assert doc["summary"]["quscore"]["scope"] == "delivery"
            assert doc["summary"]["quscore"]["score"] == 725
    elif fmt == "cbom":
        assert saved["specVersion"] == fresh["specVersion"] == "1.7"
        assert len(saved["components"]) == 8
        assert {c["name"] for c in saved["components"]} == {c["name"] for c in fresh["components"]}
    else:
        for doc in (saved, fresh):
            assert doc["version"] == "2.1.0"
            assert {row["ruleId"] for row in doc["runs"][0]["results"]} == {
                "email.dkim.signature",
                "email.smtp.session",
            }
