# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Artifact-surface scanners backed by external CBOM producers."""

from __future__ import annotations

from qureddy.scanners.artifact.adapter import CbomkitTheiaAdapter

__all__ = ["CbomkitTheiaAdapter"]
