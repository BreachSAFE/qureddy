# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Policy contracts for hosted CI topology."""

from __future__ import annotations

from pathlib import Path

CI_WORKFLOW = Path(".github/workflows/ci.yml")
BRANCH_PROTECTION = Path("scripts/setup-branch-protection.sh")
LIVE_ONLY_IF = (
    "if: ${{ github.event_name == 'schedule' || github.event_name == 'workflow_dispatch' }}"
)


def test_public_network_probes_are_scheduled_or_manual_only() -> None:
    workflow = CI_WORKFLOW.read_text(encoding="utf-8")
    live_phase = workflow.split("  phase-4-live:", 1)[1].split("  phase-5-self-scan:", 1)[0]
    self_scan = workflow.split("  phase-5-self-scan:", 1)[1].split("  phase-6-build:", 1)[0]

    assert "  schedule:" in workflow
    assert LIVE_ONLY_IF in live_phase
    assert LIVE_ONLY_IF in self_scan
    assert "scan ssh github.com" in self_scan
    assert "pytest tests/live/test_live_targets.py" in live_phase
    assert "tests/ike_lab" not in live_phase


def test_ci_verifies_direct_commits_to_main() -> None:
    """Merged commits must execute the normal CI workflow, not only CodeQL."""
    workflow = CI_WORKFLOW.read_text(encoding="utf-8")
    assert "  push:\n    branches: [main]" in workflow


def test_release_dispatch_cannot_publish_without_release_signing() -> None:
    """Manual rehearsal must not reach TestPyPI without release verification."""
    workflow = Path(".github/workflows/release.yml").read_text(encoding="utf-8")
    publish = workflow.split("  testpypi:", 1)[1]
    assert "needs: [build, verify-signing]" in publish
    assert "if: github.event_name == 'release'" in publish


def test_unit_matrix_exercises_windows_pipe_behavior() -> None:
    """Run the real bounded-process tests where selectors cannot read pipes."""
    workflow = CI_WORKFLOW.read_text(encoding="utf-8")
    unit_phase = workflow.split("  phase-2-unit:", 1)[1].split("  phase-2-ike-windows:", 1)[0]
    windows_phase = workflow.split("  phase-2-ike-windows:", 1)[1].split(
        "  phase-3-integration:", 1
    )[0]

    assert "os: [ubuntu-latest, macos-latest]" in unit_phase
    assert "runs-on: windows-latest" in windows_phase
    assert "pytest tests/test_ike_*.py" in windows_phase
    assert "needs: [phase-2-unit, phase-2-ike-windows]" in workflow


def test_windows_ike_is_explicitly_required_by_branch_protection() -> None:
    """Keep the Windows IKE job required when workflow dependencies are refactored."""
    protection = BRANCH_PROTECTION.read_text(encoding="utf-8")

    assert '"Phase 2: IKE unit (windows-latest)"' in protection


def test_blocking_package_install_smoke_is_hermetic() -> None:
    workflow = CI_WORKFLOW.read_text(encoding="utf-8")
    packaging = workflow.split("  packaging-install:", 1)[1]

    assert "scan ssh 127.0.0.1:1" in packaging
    assert "scan ssh github.com" not in packaging


def test_legacy_ci_uses_the_release_gate_secret_scanner() -> None:
    workflow = CI_WORKFLOW.read_text(encoding="utf-8")

    assert "python scripts/run_secret_scan.py" in workflow
    assert "gitleaks/gitleaks-action@" not in workflow


def test_phase_one_wires_the_openssl_subprocess_boundary_gate() -> None:
    """Rule 7.1 must run in the blocking static phase, not only at release time."""
    workflow = CI_WORKFLOW.read_text(encoding="utf-8")
    static_phase = workflow.split("  phase-1-static:", 1)[1].split("  phase-2-unit:", 1)[0]

    assert "python scripts/check_openssl_boundary.py" in static_phase


def test_live_verification_scripts_have_discoverable_local_commands() -> None:
    """Environment-specific smoke lanes remain explicit without becoming PR gates."""
    justfile = Path("justfile").read_text(encoding="utf-8")

    assert "smoke-cbom-live:" in justfile
    assert "smoke-tls-rich:" in justfile
    assert "starttls-matrix:" in justfile


def test_repository_contains_no_unconfigured_jenkins_placeholder() -> None:
    """Prevent the stale placeholder URL from returning to repository config."""
    tracked_ci_files = [Path("Jenkinsfile"), *Path(".github").rglob("*")]
    contents = "\n".join(
        path.read_text(encoding="utf-8") for path in tracked_ci_files if path.is_file()
    )

    assert "unconfigured-jenkins-location" not in contents


def test_pinned_openssl_setup_has_network_and_step_timeouts() -> None:
    workflow = CI_WORKFLOW.read_text(encoding="utf-8")
    action = Path(".github/actions/setup-openssl/action.yml").read_text(encoding="utf-8")

    assert workflow.count("timeout-minutes: 30") >= 3
    assert action.count("--connect-timeout 30 --max-time 300") == 2


def test_macos_release_artifacts_use_native_runners() -> None:
    """Both native binaries must execute before the release can attach either archive."""
    workflow = CI_WORKFLOW.with_name("openssl-legacy-artifacts.yml").read_text(encoding="utf-8")
    assert "arch: arm64\n            runner: macos-15\n" in workflow
    assert "arch: x86_64\n            runner: macos-15-intel\n" in workflow
