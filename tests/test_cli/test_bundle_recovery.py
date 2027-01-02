# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""A cancelled publication must preserve the previous completed bundle."""

from __future__ import annotations

from pathlib import Path

import pytest
import typer

from qureddy.cli._bundle import publish_bundle


def _contents(folder: Path) -> dict[str, bytes]:
    return {item.name: item.read_bytes() for item in folder.iterdir()}


@pytest.mark.parametrize(
    ("name", "after_move"),
    [("scan.json", False), ("new.txt", True), ("manifest.json", True)],
)
def test_interrupted_install_restores_originals(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, *, after_move: bool
) -> None:
    """Cancellation can land either side of a successful filesystem rename."""
    publish_bundle(tmp_path, {"scan.json": b"before"})
    original = _contents(tmp_path)
    move = Path.replace

    def cancel(source: Path, target: Path) -> Path:
        if source.parent.name.startswith(".qureddy-bundle-") and source.name == name:
            if after_move:
                move(source, target)
            raise KeyboardInterrupt
        if source.parent.name.startswith(".qureddy-backup-"):
            assert not (tmp_path / "manifest.json").exists()
        return move(source, target)

    monkeypatch.setattr(Path, "replace", cancel)
    with pytest.raises(KeyboardInterrupt):
        publish_bundle(tmp_path, {"scan.json": b"after", "new.txt": b"new"})
    assert _contents(tmp_path) == original


def test_interrupted_recovery_retains_backup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Even a second failure must leave the originals recoverable."""
    publish_bundle(tmp_path, {"scan.json": b"before"})
    original = _contents(tmp_path)
    move = Path.replace

    def cancel(source: Path, target: Path) -> Path:
        if source.parent.name.startswith(".qureddy-bundle-"):
            raise OSError("full disk")
        if source.parent.name.startswith(".qureddy-backup-"):
            raise KeyboardInterrupt
        return move(source, target)

    monkeypatch.setattr(Path, "replace", cancel)
    with pytest.raises(KeyboardInterrupt):
        publish_bundle(tmp_path, {"scan.json": b"after"})
    (backup,) = tmp_path.glob(".qureddy-backup-*")
    assert _contents(backup) == original
    assert not (tmp_path / "manifest.json").exists()


@pytest.mark.parametrize("edited", [False, True])
def test_unowned_certificate_is_never_retired(tmp_path: Path, *, edited: bool) -> None:
    """A matching name alone cannot authorize removing an optional artifact."""
    if edited:
        publish_bundle(tmp_path, {"certificates.pem": b"old"})
    (tmp_path / "certificates.pem").write_bytes(b"mine")
    original = _contents(tmp_path)
    with pytest.raises(typer.Exit) as failure:
        publish_bundle(tmp_path, {"scan.json": b"next"})
    assert failure.value.exit_code == 4
    assert _contents(tmp_path) == original
