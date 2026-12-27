# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Decode bundle objects without discarding duplicate fields or numeric types."""

from __future__ import annotations

import json
from hashlib import sha256
from pathlib import Path
from typing import Any

from qureddy.core.models import ScanResult
from qureddy.output.certificate_files import CERTIFICATE_FILES, certificate_artifacts
from qureddy.scanners.common.receipts import decode_receipt

REQUIRED_ARTIFACTS = (
    "scan.json",
    "scan.cdx.json",
    "scan.jsonl",
    "scan.rich.txt",
    "scan.md",
    "cbom.md",
    "manifest.json",
)


def read_object(text: str | bytes, source: str) -> dict[str, Any]:
    """Identify the affected artifact without echoing scan contents."""
    try:
        return decode_receipt(text.encode("utf-8") if isinstance(text, str) else text)
    except ValueError as exc:
        raise ValueError(f"{source}: {exc}") from exc


def same_json(left: object, right: object) -> bool:
    """Compare JSON values independently of key order, keeping true, 1 and 1.0 distinct."""
    return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(
        right, sort_keys=True, allow_nan=False
    )


def validated_scan(canonical: dict[str, Any]) -> ScanResult:
    """Reject drift in computed fields as well as unknown input before replay."""
    try:
        result = ScanResult.model_validate(canonical)
    except AttributeError, TypeError, ValueError:
        raise ValueError("scan.json: invalid ScanResult") from None
    if result.schema_version != "qureddy.scan.v1" or not same_json(
        canonical, result.model_dump(mode="json")
    ):
        raise ValueError("scan.json: document differs from its canonical ScanResult")
    return result


def certificate_differences(result: ScanResult, directory: Path) -> dict[str, int]:
    """Compare exact occurrence order and bytes independently of manifest self-consistency."""
    expected = certificate_artifacts(result)
    differences = {}
    for name in CERTIFICATE_FILES:
        path = directory / name
        if name not in expected:
            if path.exists() or path.is_symlink():
                differences[name] = 1
        elif (
            path.is_symlink() or not path.is_file() or path.read_bytes() != expected[name].encode()
        ):
            differences[name] = 1
    return differences


def validate_manifest(run_dir: Path, sarif: Path | None = None) -> None:
    """Reject an incomplete or tampered bundle before validating projections."""
    manifest = read_object((run_dir / "manifest.json").read_bytes(), "manifest.json")
    if manifest.get("schema_version") != "qureddy.output_bundle.v1":
        raise ValueError("manifest.json: unsupported schema_version")
    if manifest.get("status") != "complete":
        raise ValueError("manifest.json: bundle is not complete")
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list):
        raise ValueError("manifest.json: artifacts must be an array")
    names: list[str] = []
    for artifact in artifacts:
        if not isinstance(artifact, dict) or not isinstance(artifact.get("name"), str):
            raise ValueError("manifest.json: malformed artifact entry")
        name = artifact["name"]
        if Path(name).name != name:
            raise ValueError(f"manifest.json: invalid artifact name: {name}")
        names.append(name)
        path = run_dir / name
        try:
            data = path.read_bytes()
        except OSError as exc:
            raise ValueError(f"manifest.json: cannot read artifact {name}: {exc}") from exc
        if artifact.get("size") != len(data):
            raise ValueError(f"manifest.json: size mismatch for {path.name}")
        if artifact.get("sha256") != sha256(data).hexdigest():
            raise ValueError(f"manifest.json: digest mismatch for {path.name}")
    listed = set(names)
    if len(listed) != len(names):
        raise ValueError("manifest.json: duplicate artifact names")
    expected = set(REQUIRED_ARTIFACTS) - {"manifest.json"}
    present = {
        path.name for path in run_dir.iterdir() if path.is_file() and path.name != "manifest.json"
    }
    # Only an explicitly supplied, unlisted sidecar can sit outside the manifest.
    if sarif and sarif.name not in listed and sarif.parent.resolve() == run_dir.resolve():
        present.discard(sarif.name)
    if listed != present or not expected <= listed:
        raise ValueError(f"manifest.json: artifact list does not match bundle: {listed ^ present}")
