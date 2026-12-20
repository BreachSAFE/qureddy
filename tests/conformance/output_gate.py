# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Local and Jenkins acceptance pass, explicitly invoked by just validate-outputs.

Default cases exercise the real CLI with local files or complete replay shims.
A supplied archive replaces the replay inputs and is never rescanned or modified.
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from scripts.validate_output_bundle import validate_bundle

from tests.conformance.harness import ROOT, independent_cli_errors, verify_independent_cli

_ARCHIVE = os.environ.get("QUREDDY_BUNDLE_ROOT")
_REPLAY = ("classical", "refused", "certificate")


def _cases() -> list[str]:
    """Discover partial bundles too. An empty archive must produce a failing run."""
    if not _ARCHIVE:
        return list(_REPLAY)
    root = Path(_ARCHIVE)
    if not root.is_dir():
        raise pytest.UsageError("Expected a directory containing scan bundles")
    cases = set()
    for path in root.rglob("*"):
        if path.name in {
            "manifest.json",
            "scan.json",
            "scan.rich.txt",
            "scan.cdx.json",
            "scan.jsonl",
        }:
            cases.add(path.parent.relative_to(root).as_posix())
        elif path.name.endswith(".cdx.json"):
            cases.add(path.relative_to(root).as_posix())
    if not cases:
        raise pytest.UsageError("No scan bundles or standalone CBOMs found")
    return sorted(cases)


def _replay(case: str, directory: Path) -> tuple[str, str]:
    """Capture the expected process outcome separately from its rendered status."""
    fixtures = ROOT / "tests" / "fixtures"
    target = "192.0.2.10"
    suffix = ".cmd" if sys.platform == "win32" else ".sh"
    scanner, status, code = "tls", "completed", 0
    options = ["--skip-legacy-openssl"]
    if case == "certificate":
        scanner, target, options = "cert", str(fixtures / "certs" / "self_signed.pem"), []
        binary = os.environ.get("QUREDDY_OPENSSL") or shutil.which("openssl")
        assert binary, "Set QUREDDY_OPENSSL to the local OpenSSL executable"
    elif case == "refused":
        status, code = "target_connect_failed", 2
        binary = str(fixtures / "openssl" / "fake" / f"openssl_connect_refused{suffix}")
    else:
        binary = str(ROOT / "tests" / "conformance" / "shims" / f"openssl_classical_replay{suffix}")
    args = [sys.executable, "-m", "qureddy", "scan", scanner, target, *options, "--openssl", binary]
    result = subprocess.run(  # noqa: S603 - fixed module and repo fixtures, no shell.
        [*args, "--output-dir", str(directory)], capture_output=True, timeout=60, check=False
    )
    assert result.returncode == code, f"{case} CLI returned {result.returncode}, expected {code}"
    native = json.loads((directory / "scan.json").read_bytes())
    assert native["scan"]["status"] == status
    assert native["evidence"], "Replay missing evidence"
    assert native["findings"], "Replay missing findings"
    if code == 0:
        assert json.loads((directory / "scan.cdx.json").read_bytes())["components"]
    return scanner, target


def _check_theia(path: Path) -> None:
    """Directory and image scans emit standalone CycloneDX 1.6, without a bundle."""
    payload = json.loads(path.read_bytes())
    assert (payload["bomFormat"], payload["specVersion"]) == ("CycloneDX", "1.6")
    binary = shutil.which("cyclonedx")
    assert binary, "Standalone artifact checks require the pinned CycloneDX CLI"
    system = {"darwin": "osx", "win32": "windows"}.get(sys.platform, sys.platform)
    machine = platform.machine().lower()
    arch = {"x86_64": "x64", "amd64": "x64", "aarch64": "arm64"}.get(machine, machine)
    verify_independent_cli(Path(binary), f"{system}-{arch}")
    errors = independent_cli_errors(Path(binary), path, version="v1_6")
    assert not errors, errors


@pytest.mark.parametrize("case", _cases())
def test_output(case: str, tmp_path: Path) -> None:
    """Produce one JUnit result per CLI execution or retained artifact."""
    if _ARCHIVE:
        directory = Path(_ARCHIVE) / case
        if directory.is_file():
            _check_theia(directory)
            return
        native = json.loads((directory / "scan.json").read_bytes())
        scanner, target = native["scan"]["scanner_name"], native["target"]["original_input"]
    else:
        directory = tmp_path / "run"
        scanner, target = _replay(case, directory)
    validate_bundle(directory, scanner, target, check_evidence=True)
