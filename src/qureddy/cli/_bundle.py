# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Projection bytes → private stage → install files → publish manifest last.

On failure, restore the previous files before restoring their manifest. If
recovery fails the backup remains available and no new manifest is published.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import tempfile
from pathlib import Path

from qureddy.cli._errors import EXIT_INTERNAL_ERROR, EXIT_USAGE, _fail

_REPORTS = ("report.pdf", "report.html")
_MANIFEST = "manifest.json"
_SCHEMA = "qureddy.output_bundle.v1"


def managed_names(files: dict[str, bytes]) -> tuple[str, ...]:
    """Include possible stale artifacts in both input alias checks and rollback."""
    return tuple(dict.fromkeys((_MANIFEST, *files, "certificate.pem", *_REPORTS)))


def _artifact(path: Path) -> dict[str, str | int]:
    """Describe the bytes on disk, independent of platform line endings."""
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return {"name": path.name, "size": path.stat().st_size, "sha256": digest}


def _owns_report(path: Path) -> bool:
    """Only retire a document that still matches the prior completed manifest."""
    manifest = path.parent / _MANIFEST
    if not manifest.is_file():
        return False
    try:
        prior = json.loads(manifest.read_bytes())
    except ValueError, RecursionError:
        return False
    return (
        isinstance(prior, dict)
        and prior.get("schema_version") == _SCHEMA
        and prior.get("status") == "complete"
        and isinstance(prior.get("artifacts"), list)
        and _artifact(path) in prior["artifacts"]
    )


def publish_bundle(output_dir: Path, files: dict[str, bytes]) -> None:
    """Keep unrelated or user-edited reports intact when reusing a directory."""
    stage: Path | None = None
    backup: Path | None = None
    preserve_backup = False
    installed: list[Path] = []
    try:
        for name in _REPORTS:
            path = output_dir / name
            if name not in files and path.exists() and not _owns_report(path):
                _fail(
                    f"move unrelated or edited report before reusing --output-dir: {path}",
                    EXIT_USAGE,
                )
        stage = _stage_bundle(output_dir, files)
        backup = Path(tempfile.mkdtemp(prefix=".qureddy-backup-", dir=output_dir))
        _install_staged_bundle(output_dir, stage, files, backup, installed)
    except OSError as exc:
        preserve_backup, rollback_error = _rollback_bundle(output_dir, backup, installed)
        if rollback_error is not None:
            _fail(rollback_error, EXIT_INTERNAL_ERROR)
        if not preserve_backup:
            backup = None
        _fail(
            f"cannot publish scan bundle in {output_dir}: {exc.strerror or exc}",
            EXIT_INTERNAL_ERROR,
        )
    finally:
        if stage is not None:
            shutil.rmtree(stage, ignore_errors=True)
        if backup is not None and not preserve_backup:
            shutil.rmtree(backup, ignore_errors=True)


def _stage_bundle(output_dir: Path, files: dict[str, bytes]) -> Path:
    """Write all projections and their manifest into a private stage."""
    stage = Path(tempfile.mkdtemp(prefix=".qureddy-bundle-", dir=output_dir))
    try:
        for name, content in files.items():
            (stage / name).write_bytes(content)
        manifest = {
            "schema_version": _SCHEMA,
            "status": "complete",
            "artifacts": [_artifact(stage / name) for name in files],
        }
        (stage / _MANIFEST).write_text(
            json.dumps(manifest, indent=2, ensure_ascii=True) + "\n", encoding="utf-8"
        )
    except OSError:
        shutil.rmtree(stage, ignore_errors=True)
        raise
    return stage


def _install_staged_bundle(
    output_dir: Path,
    stage: Path,
    files: dict[str, bytes],
    backup: Path,
    installed: list[Path],
) -> None:
    """Replace managed files while exposing partial progress to rollback."""
    # Hide the completion marker before changing any file it describes.
    for name in managed_names(files):
        destination = output_dir / name
        if destination.exists():
            destination.replace(backup / name)
        if name in files:
            (stage / name).replace(destination)
            installed.append(destination)
    (stage / _MANIFEST).replace(output_dir / _MANIFEST)


def _rollback_bundle(
    output_dir: Path, backup: Path | None, installed: list[Path]
) -> tuple[bool, str | None]:
    """Restore a prior bundle and report whether a failed restore needs preserving."""
    try:
        for destination in installed:
            destination.unlink(missing_ok=True)
        if backup is not None:
            for saved in sorted(backup.iterdir(), key=lambda path: path.name == _MANIFEST):
                saved.replace(output_dir / saved.name)
    except OSError as rollback_exc:
        backup_location = backup if backup is not None else output_dir
        return (
            True,
            f"cannot publish scan bundle in {output_dir}; rollback failed "
            f"({rollback_exc}) - originals kept in {backup_location}",
        )
    if backup is not None:
        shutil.rmtree(backup, ignore_errors=True)
    return False, None
