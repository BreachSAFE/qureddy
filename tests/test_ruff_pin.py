# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Keep local formatting hooks aligned with the project's locked linter."""

from __future__ import annotations

import tomllib
from pathlib import Path

import yaml


def test_pre_commit_uses_the_locked_ruff_version() -> None:
    """Identical source must see the same Ruff version in hooks and CI."""
    root = Path(__file__).resolve().parents[1]
    packages = tomllib.loads((root / "uv.lock").read_text())["package"]
    (version,) = (package["version"] for package in packages if package["name"] == "ruff")
    repos = yaml.safe_load((root / ".pre-commit-config.yaml").read_text())["repos"]
    (ruff,) = (
        repo for repo in repos if repo["repo"] == "https://github.com/astral-sh/ruff-pre-commit"
    )
    assert ruff["rev"] == f"v{version}"
