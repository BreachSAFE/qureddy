# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Projection bytes → private stage → install files → publish optional manifest last.

On failure, restore the previous files before restoring their manifest. If
recovery fails the backup remains available and no new manifest is published.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import tempfile
from contextlib import ExitStack
from pathlib import Path
from types import MappingProxyType

from qureddy.cli._errors import EXIT_INTERNAL_ERROR, EXIT_USAGE, _fail
from qureddy.core.models import OutputFormat
from qureddy.output.certificate_files import CERTIFICATE_FILES

REPORT_NAMES = MappingProxyType(
    {
        OutputFormat.RICH: "scan.rich.txt",
        OutputFormat.RICH4: "scan.rich.txt",
        OutputFormat.JSON: "scan.json",
        OutputFormat.CBOM: "scan.cdx.json",
        OutputFormat.JSONL: "scan.jsonl",
        OutputFormat.CSV: "scan.csv",
        OutputFormat.MARKDOWN: "scan.md",
        OutputFormat.PDF: "report.pdf",
        OutputFormat.HTML: "report.html",
        OutputFormat.SARIF: "scan.sarif",
        OutputFormat.OCSF: "scan.ocsf.jsonl",
        OutputFormat.NUCLEI: "scan.nuclei.jsonl",
    }
)
_OPTIONAL = (
    *CERTIFICATE_FILES,
    REPORT_NAMES[OutputFormat.PDF],
    REPORT_NAMES[OutputFormat.HTML],
    REPORT_NAMES[OutputFormat.SARIF],
    REPORT_NAMES[OutputFormat.OCSF],
    REPORT_NAMES[OutputFormat.NUCLEI],
)
_MANIFEST = "manifest.json"
_SCHEMA = "qureddy.output_bundle.v1"


def managed_names(files: dict[str, bytes]) -> tuple[str, ...]:
    """Include possible stale artifacts in both input alias checks and rollback."""
    return tuple(dict.fromkeys((_MANIFEST, *files, *_OPTIONAL)))


def _artifact(path: Path) -> dict[str, str | int]:
    """Describe the bytes on disk, independent of platform line endings."""
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return {"name": path.name, "size": path.stat().st_size, "sha256": digest}


def _owns_artifact(path: Path) -> bool:
    """Only retire an artifact that still matches the prior completed manifest."""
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


def _check_retired_artifacts(output_dir: Path, files: dict[str, bytes]) -> None:
    """Only remove unselected artifacts belonging to the preceding bundle."""
    for name in _OPTIONAL:
        path = output_dir / name
        if name not in files and path.exists() and not _owns_artifact(path):
            _fail(
                f"move unrelated or edited artifact before reusing --output-dir: {path}",
                EXIT_USAGE,
            )


def _check_standalone_files(output_dir: Path, files: dict[str, bytes]) -> None:
    """A selection cannot silently invalidate a completed bundle's manifest."""
    for name in files:
        path = output_dir / name
        if path.is_file() and _owns_artifact(path):
            _fail("reports belong to a bundle. Use --output-dir or another directory", EXIT_USAGE)


def publish_bundle(output_dir: Path, files: dict[str, bytes], *, manifest: bool = True) -> None:
    """Selections replace only their named files. A bundle also owns its manifest."""
    try:
        if manifest:
            _check_retired_artifacts(output_dir, files)
        else:
            _check_standalone_files(output_dir, files)
        with tempfile.TemporaryDirectory(
            prefix=".qureddy-bundle-", dir=output_dir, ignore_cleanup_errors=True
        ) as folder:
            stage = Path(folder)
            for name, content in files.items():
                path = stage / name
                if not manifest:
                    # Match the private mkstemp mode of standalone -o reports.
                    path.touch(mode=0o600, exist_ok=False)
                path.write_bytes(content)
            if manifest:
                _stage_manifest(stage, files)
            names = managed_names(files) if manifest else tuple(files)
            _install_staged_bundle(output_dir, stage, files, names)
    except OSError as exc:
        _fail(
            f"cannot publish scan bundle in {output_dir}: {exc.strerror or exc}",
            EXIT_INTERNAL_ERROR,
        )


def _stage_manifest(stage: Path, files: dict[str, bytes]) -> None:
    """Describe exactly the bytes already staged for this bundle."""
    manifest = {
        "schema_version": _SCHEMA,
        "status": "complete",
        "artifacts": [_artifact(stage / name) for name in files],
    }
    (stage / _MANIFEST).write_text(
        json.dumps(manifest, indent=2, ensure_ascii=True) + "\n", encoding="utf-8"
    )


def _install_staged_bundle(
    output_dir: Path, stage: Path, files: dict[str, bytes], names: tuple[str, ...]
) -> None:
    """Schedule rollback before touching the previous bundle, including on Ctrl-C."""
    backup = Path(tempfile.mkdtemp(prefix=".qureddy-backup-", dir=output_dir))
    installed: list[Path] = []
    with ExitStack() as recovery:
        recovery.callback(_rollback_bundle, output_dir, backup, installed)
        # Hide the old manifest first. Track each destination before its rename,
        # since a cancellation may arrive just after the system call succeeds.
        for name in names:
            destination = output_dir / name
            if destination.exists():
                destination.replace(backup / name)
            if name in files:
                installed.append(destination)
                (stage / name).replace(destination)
        if _MANIFEST in names:
            installed.append(output_dir / _MANIFEST)
            (stage / _MANIFEST).replace(output_dir / _MANIFEST)
        recovery.pop_all()
    shutil.rmtree(backup, ignore_errors=True)


def _rollback_bundle(output_dir: Path, backup: Path, installed: list[Path]) -> None:
    """Hide the new manifest first. Preserve remaining originals on failed recovery."""
    try:
        for destination in reversed(installed):
            destination.unlink(missing_ok=True)
        for saved in sorted(backup.iterdir(), key=lambda path: path.name == _MANIFEST):
            saved.replace(output_dir / saved.name)
        backup.rmdir()
    except OSError as exc:
        _fail(
            f"cannot publish scan bundle in {output_dir}. "
            f"rollback failed ({exc}) - originals kept in {backup}",
            EXIT_INTERNAL_ERROR,
        )
