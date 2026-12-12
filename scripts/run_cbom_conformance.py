#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Run the installed-console, schema, independent-CLI, and semantic CBOM gate."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, cast

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPOSITORY_ROOT))

from tests.conformance.harness import (  # noqa: E402
    FIXTURE_DIR,
    ROOT,
    independent_cli_errors,
    load_manifest,
    normalized_volatile_fields,
    official_errors,
    semantic_errors,
    sha256,
    verify_independent_cli,
)

_TARGET_FAILURE_EXIT = 2


def parse_args() -> argparse.Namespace:
    """Parse conformance gate arguments."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--cyclonedx-cli", required=True, type=Path)
    parser.add_argument("--tool-asset-key", required=True)
    parser.add_argument("--qureddy-console", required=True, type=Path)
    parser.add_argument("--live-openssl", type=Path)
    parser.add_argument("--live-pq-target")
    parser.add_argument("--live-legacy-target")
    parser.add_argument(
        "--live-only",
        action="store_true",
        help="skip replay/fixture checks and run only the real live CBOM checks",
    )
    return parser.parse_args()


def _assert_outcome(actual: list[str], expected_reject: bool, label: str) -> None:
    if bool(actual) is not expected_reject:
        msg = f"{label}: expected reject={expected_reject}, errors={actual!r}"
        raise RuntimeError(msg)


def _validate_fixture_matrix(binary: Path) -> None:
    for name, details in load_manifest()["fixtures"].items():
        path = FIXTURE_DIR / details["kind"] / f"{name}.cbom.json"
        if sha256(path) != details["sha256"]:
            msg = f"{name}: fixture digest mismatch"
            raise RuntimeError(msg)
        payload = json.loads(path.read_text(encoding="utf-8"))
        _assert_outcome(official_errors(payload), details["official_rejects"], f"{name}:schema")
        _assert_outcome(semantic_errors(payload), details["semantic_rejects"], f"{name}:semantic")
        _assert_outcome(
            independent_cli_errors(binary, path),
            details["cli_rejects"],
            f"{name}:cyclonedx-cli",
        )


def _capture_final_bytes(
    console: Path,
    output: Path,
    *,
    openssl: Path,
    target: str,
    expected_exit: int,
    skip_legacy_openssl: bool = False,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    command = [
        str(console),
        "scan",
        "tls",
        target,
        "--format",
        "cbom",
        "--deterministic",
        "--skip-legacy-openssl",
        "--openssl",
        str(openssl),
        # The replay shim is a bounded classical fixture.  Do not add the
        # machine's optional legacy runtime to this deterministic contract.
        "--skip-legacy-openssl",
    ]
    if skip_legacy_openssl:
        command.append("--skip-legacy-openssl")
    completed = subprocess.run(  # noqa: S603 - CI supplies the installed console path.
        command,
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
        env=env,
    )
    if completed.returncode != expected_exit or completed.stderr:
        msg = (
            f"installed console contract failed: exit={completed.returncode}, "
            f"stderr={completed.stderr!r}"
        )
        raise RuntimeError(msg)
    output.write_text(completed.stdout, encoding="utf-8")
    return cast("dict[str, Any]", json.loads(completed.stdout))


def _validate_hash_seed_determinism(binary: Path, console: Path) -> None:
    """Prove deterministic CBOM bytes are stable across Python hash seeds (#196).

    The in-process repeatability check proves repeated rendering inside one
    interpreter is stable, but not that set/dict iteration order cannot shift the
    emitted bytes between processes. LeanSpec's filler regenerates its public
    vectors under two distinct ``PYTHONHASHSEED`` values before byte comparison;
    mirror that here by replaying the same classical scan through the installed
    console under ``PYTHONHASHSEED=1`` and ``PYTHONHASHSEED=2`` and comparing the
    final byte streams exactly, then re-running the pinned schema, semantic, and
    independent CycloneDX CLI gates on each output.
    """
    suffix = ".cmd" if os.name == "nt" else ".sh"
    classical_replay = ROOT / f"tests/conformance/shims/openssl_classical_replay{suffix}"
    with tempfile.TemporaryDirectory(prefix="qureddy-cbom-hashseed-") as directory:
        root = Path(directory)
        seed_bytes: list[str] = []
        seed_paths: list[Path] = []
        for seed in ("1", "2"):
            path = root / f"classical-seed-{seed}.cbom.json"
            environment = {**os.environ, "PYTHONHASHSEED": seed}
            payload = _capture_final_bytes(
                console,
                path,
                openssl=classical_replay,
                target="192.0.2.10",
                expected_exit=0,
                skip_legacy_openssl=True,
                env=environment,
            )
            if errors := official_errors(payload):
                raise RuntimeError(f"seed {seed}: official schema errors: {errors!r}")
            if errors := semantic_errors(payload):
                raise RuntimeError(f"seed {seed}: semantic errors: {errors!r}")
            if errors := independent_cli_errors(binary, path):
                raise RuntimeError(f"seed {seed}: cyclonedx-cli errors: {errors!r}")
            seed_bytes.append(path.read_text(encoding="utf-8"))
            seed_paths.append(path)
        if seed_bytes[0] != seed_bytes[1]:
            msg = (
                "deterministic CBOM bytes differ across PYTHONHASHSEED "
                f"({seed_paths[0].name} vs {seed_paths[1].name})"
            )
            raise RuntimeError(msg)


def _validate_installed_console(binary: Path, console: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="qureddy-cbom-conformance-") as directory:
        root = Path(directory)
        first_path = root / "classical-first.cbom.json"
        second_path = root / "classical-second.cbom.json"
        failure_path = root / "failed-target.cbom.json"
        suffix = ".cmd" if os.name == "nt" else ".sh"
        classical_replay = ROOT / f"tests/conformance/shims/openssl_classical_replay{suffix}"
        first = _capture_final_bytes(
            console,
            first_path,
            openssl=classical_replay,
            target="192.0.2.10",
            expected_exit=0,
            skip_legacy_openssl=True,
        )
        second = _capture_final_bytes(
            console,
            second_path,
            openssl=classical_replay,
            target="192.0.2.10",
            expected_exit=0,
            skip_legacy_openssl=True,
        )
        failure = _capture_final_bytes(
            console,
            failure_path,
            openssl=ROOT / f"tests/fixtures/openssl/fake/openssl_connect_refused{suffix}",
            target="192.0.2.1",
            expected_exit=_TARGET_FAILURE_EXIT,
            skip_legacy_openssl=True,
        )
        if normalized_volatile_fields(first) != normalized_volatile_fields(second):
            msg = "installed console output is nondeterministic in deterministic mode"
            raise RuntimeError(msg)
        _assert_positive_inventory(first)
        for path, payload in (
            (first_path, first),
            (second_path, second),
            (failure_path, failure),
        ):
            if errors := official_errors(payload):
                raise RuntimeError(f"{path.name}: official schema errors: {errors!r}")
            if errors := semantic_errors(payload):
                raise RuntimeError(f"{path.name}: semantic errors: {errors!r}")
            if errors := independent_cli_errors(binary, path):
                raise RuntimeError(f"{path.name}: cyclonedx-cli errors: {errors!r}")


def _assert_positive_inventory(payload: dict[str, Any]) -> None:
    component_refs = {component["bom-ref"] for component in payload.get("components", [])}
    if "crypto/algorithm/x25519" not in component_refs:
        msg = "installed positive canary omitted the observed classical algorithm"
        raise RuntimeError(msg)
    dependencies = {entry["ref"]: entry for entry in payload.get("dependencies", [])}
    endpoint = dependencies.get("endpoint", {})
    if "crypto/algorithm/x25519" not in endpoint.get("provides", []):
        msg = "installed positive canary omitted the endpoint provides relationship"
        raise RuntimeError(msg)


def _assert_live_pq_inventory(payload: dict[str, Any], target: str) -> None:
    """Require a real live target to produce a positively classified PQ asset."""
    for component in payload.get("components", []):
        properties = component.get("cryptoProperties", {}).get("algorithmProperties", {})
        if (
            properties.get("primitive") == "kem"
            and isinstance(properties.get("nistQuantumSecurityLevel"), int)
            and properties["nistQuantumSecurityLevel"] > 0
        ):
            return
    raise RuntimeError(f"live PQ target {target!r} emitted no classified PQ KEM")


def _assert_live_legacy_inventory(payload: dict[str, Any], target: str) -> None:
    """Require a real legacy target to produce a protocol cipher-suite asset."""
    for component in payload.get("components", []):
        protocol = component.get("cryptoProperties", {}).get("protocolProperties", {})
        if protocol.get("cipherSuites"):
            return
    raise RuntimeError(f"live legacy target {target!r} emitted no protocol cipher suites")


def _validate_live_scans(
    binary: Path,
    console: Path,
    openssl: Path,
    pq_target: str,
    legacy_target: str,
) -> None:
    """Run independent validation against two real ``--format cbom`` scans (#965)."""
    with tempfile.TemporaryDirectory(prefix="qureddy-cbom-live-conformance-") as directory:
        root = Path(directory)
        for label, target, assertion in (
            ("pq", pq_target, _assert_live_pq_inventory),
            ("legacy", legacy_target, _assert_live_legacy_inventory),
        ):
            path = root / f"{label}.cbom.json"
            payload = _capture_final_bytes(
                console,
                path,
                openssl=openssl,
                target=target,
                expected_exit=0,
            )
            if errors := official_errors(payload):
                raise RuntimeError(f"live {label}: official schema errors: {errors!r}")
            if errors := semantic_errors(payload):
                raise RuntimeError(f"live {label}: semantic errors: {errors!r}")
            if errors := independent_cli_errors(binary, path):
                raise RuntimeError(f"live {label}: cyclonedx-cli errors: {errors!r}")
            assertion(payload, target)


def main() -> None:
    """Run the complete fail-closed conformance gate."""
    args = parse_args()
    cyclonedx_cli = args.cyclonedx_cli.resolve(strict=True)
    qureddy_console = args.qureddy_console.resolve(strict=True)
    verify_independent_cli(cyclonedx_cli, args.tool_asset_key)
    if not args.live_only:
        _validate_fixture_matrix(cyclonedx_cli)
        _validate_installed_console(cyclonedx_cli, qureddy_console)
        _validate_hash_seed_determinism(cyclonedx_cli, qureddy_console)
    live_args = (args.live_openssl, args.live_pq_target, args.live_legacy_target)
    if args.live_only and not all(value is not None for value in live_args):
        raise RuntimeError("--live-only requires all three live CBOM arguments")
    if any(value is not None for value in live_args):
        if not all(value is not None for value in live_args):
            raise RuntimeError(
                "--live-openssl, --live-pq-target, and --live-legacy-target must be supplied together"
            )
        _validate_live_scans(
            cyclonedx_cli,
            qureddy_console,
            args.live_openssl.resolve(strict=True),
            args.live_pq_target,
            args.live_legacy_target,
        )
    print("CycloneDX 1.7 final-byte conformance: PASS")


if __name__ == "__main__":
    main()
