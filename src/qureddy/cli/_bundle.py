# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Projection bytes → private stage → install files → publish optional manifest last.

On failure, restore the previous files before restoring their manifest. If
recovery fails the backup remains available and no new manifest is published.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import tempfile
from collections.abc import Iterable
from contextlib import ExitStack
from datetime import UTC
from pathlib import Path
from types import MappingProxyType

from qureddy.cli._errors import EXIT_INTERNAL_ERROR, EXIT_USAGE, _fail
from qureddy.cli._options import DOCUMENT_FORMATS
from qureddy.core.models import OutputFormat, ScanResult, ScanTarget
from qureddy.output.certificate_files import CERTIFICATE_FILES

REPORT_NAMES = MappingProxyType(
    {
        OutputFormat.RICH: "scan.rich.txt",
        OutputFormat.RICH4: "scan.rich.txt",
        OutputFormat.JSON: "scan.json",
        OutputFormat.CBOM: "scan.cdx.json",
        OutputFormat.JSONL: "scan.jsonl",
        OutputFormat.CSV: "findings.csv",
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
# Retire old exports only when the preceding manifest owns their exact bytes.
_RETIRED = frozenset({"scan.csv", "certificate.pem", "evidence.csv"})
_CHECK_ON_REFRESH = _RETIRED.union(_OPTIONAL)
_MANIFEST = "manifest.json"
_SCHEMA = "qureddy.output_bundle.v1"
_MAX_HOST_LENGTH = 200
_ENDPOINT_DOCUMENT = re.compile(
    rf"qureddy-[A-Za-z0-9_.-]{{1,{_MAX_HOST_LENGTH}}}-"
    r"[0-9]{1,5}-[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{6}Z\.(?:html|pdf)"
)


def report_name(result: ScanResult, fmt: OutputFormat) -> str:
    """Name endpoint documents from the same target and UTC completion time as the report."""
    target = result.target
    if fmt not in DOCUMENT_FORMATS or not isinstance(target, ScanTarget) or target.subject:
        return REPORT_NAMES[fmt]
    host = re.sub(r"[^A-Za-z0-9_.-]", "_", target.host)
    if len(host) > _MAX_HOST_LENGTH:
        # Keep long DNS names distinct within a 255-byte filename.
        suffix = "-" + hashlib.sha256(host.encode()).hexdigest()[:12]
        host = host[: _MAX_HOST_LENGTH - len(suffix)] + suffix
    stamp = result.scan.completed_at.astimezone(UTC).strftime("%Y-%m-%dT%H%M%SZ")
    return f"qureddy-{host}-{target.port}-{stamp}.{fmt.value}"


def _artifact(path: Path) -> dict[str, str | int]:
    """Describe the bytes on disk, independent of platform line endings."""
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return {"name": path.name, "size": path.stat().st_size, "sha256": digest}


def _completed_artifacts(prior: object) -> list[dict[str, str | int]]:
    """Only a completed bundle in the supported schema can claim previous files."""
    if (
        isinstance(prior, dict)
        and prior.get("schema_version") == _SCHEMA
        and prior.get("status") == "complete"
        and isinstance(prior.get("artifacts"), list)
    ):
        return [entry for entry in prior["artifacts"] if isinstance(entry, dict)]
    return []


def _prior_artifacts(directory: Path) -> list[dict[str, str | int]]:
    """Read only completed manifests. Treat artifact names as untrusted input."""
    manifest = directory / _MANIFEST
    if manifest.is_symlink() or not manifest.is_file():
        return []
    try:
        prior = json.loads(manifest.read_bytes())
    except ValueError, RecursionError:
        return []
    return _completed_artifacts(prior)


def managed_names(directory: Path, files: Iterable[str]) -> tuple[str, ...]:
    """Check the same paths before conversion and during rollback, including old reports."""
    try:
        prior = _prior_artifacts(directory)
    except OSError as exc:
        _fail(f"cannot read bundle manifest in {directory}: {exc.strerror}", EXIT_USAGE)
    # Only accept generated basenames. A manifest must never name an arbitrary path.
    previous = (
        name
        for entry in prior
        if isinstance(name := entry.get("name"), str)
        and (name in _RETIRED or _ENDPOINT_DOCUMENT.fullmatch(name))
    )
    return tuple(dict.fromkeys((_MANIFEST, *files, *_OPTIONAL, *previous)))


def _requires_ownership(name: str, *, manifest: bool) -> bool:
    """A directory selection also chooses the findings and endpoint filenames for the user."""
    if manifest and name in _CHECK_ON_REFRESH:
        return True
    return name == REPORT_NAMES[OutputFormat.CSV] or _ENDPOINT_DOCUMENT.fullmatch(name) is not None


def _check_replacement(path: Path, *, owned: bool, manifest: bool, protected: bool) -> None:
    """Protect bundle files from standalone writes and edited exports from refresh."""
    if not manifest and owned:
        _fail("reports belong to a bundle. Use --output-dir or another directory", EXIT_USAGE)
    if protected and not owned:
        _fail(
            f"move unrelated or edited artifact before reusing output directory: {path}",
            EXIT_USAGE,
        )


def _check_ownership(directory: Path, names: tuple[str, ...], *, manifest: bool) -> None:
    """Recheck file digests just before publication so a user edit survives a refresh."""
    prior = _prior_artifacts(directory)
    for name in names:
        path = directory / name
        if name == _MANIFEST or not path.is_file():
            continue
        protected = _requires_ownership(name, manifest=manifest)
        if manifest and not protected:
            continue
        owned = _artifact(path) in prior
        _check_replacement(path, owned=owned, manifest=manifest, protected=protected)


def publish_bundle(
    output_dir: Path,
    files: dict[str, bytes],
    *,
    manifest: bool = True,
    names: tuple[str, ...] | None = None,
) -> None:
    """Selections replace only their named files. A bundle also owns its manifest."""
    try:
        if names is None:
            names = managed_names(output_dir, files) if manifest else tuple(files)
        _check_ownership(output_dir, names, manifest=manifest)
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
