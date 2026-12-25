# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Configured local directory → exact domain input and saved signing keys.

Domain → one trusted receipt or one untrusted .eml
Signing owner → one saved TXT response, separately checked against its question
Used key files → protected input identities before any output is opened
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.errors import TargetParseError
from qureddy.scanners.email.saved_key import SavedKey, read_key

if TYPE_CHECKING:
    from pathlib import Path


_MAX_KEY_OWNER = 250


class EmailProfile:
    """One invocation's local input source. Never search arbitrary mail folders."""

    def __init__(self, directory: Path) -> None:
        """Pin a single trusted root for both domain records and signing keys."""
        self._root = directory.resolve(strict=True)
        if not self._root.is_dir():
            raise TargetParseError("expected a configured email directory")
        self._used: dict[Path, SavedKey] = {}

    @property
    def used_keys(self) -> tuple[Path, ...]:
        """Preserve CLI input protections for automatically selected files."""
        return tuple(self._used)

    def _select(self, name: str, extensions: tuple[str, ...]) -> Path | None:
        matches: list[Path] = []
        for suffix in extensions:
            candidate = self._root / f"{name}.{suffix}"
            if not candidate.resolve().is_relative_to(self._root):
                raise TargetParseError("email profile points outside its configured directory")
            if candidate.is_file():
                matches.append(candidate)
        if len(matches) > 1:
            raise TargetParseError("multiple email sources match, select a file explicitly")
        return next(iter(matches), None)

    def domain_file(self, domain: str) -> Path:
        """A matching file name alone is insufficient. The importer checks the author too."""
        path = self._select(domain.lower().removesuffix("."), ("json", "eml"))
        if path is None:
            raise TargetParseError("no saved domain profile, supply a .eml or JSON receipt")
        return path

    def keys(self, owners: tuple[str, ...]) -> dict[str, SavedKey]:
        """Only exact normalized owners from the bounded message header are considered."""
        results: dict[str, SavedKey] = {}
        for owner in sorted(set(owners)):
            # RFC 1035 §2.3.4. Leave room for the suffix on 255-byte filesystems.
            if len(owner) > _MAX_KEY_OWNER:
                continue
            path = self._select(f"keys/{owner}", ("txt", "wire"))
            if path is None:
                continue
            if path not in self._used:
                self._used[path] = read_key(path)
            saved = self._used[path]
            if saved.key.owner != owner:
                raise TargetParseError("saved key belongs to another signing owner")
            results[owner] = saved
        return results
