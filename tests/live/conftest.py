# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Local report validation against a fresh CLI run with a disposable TLS server."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.live.test_pure_pq_local import _scan_groups


@pytest.fixture(scope="session")
def loopback_bundle(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Share the untouched report. Each negative control edits its own copy."""
    root = tmp_path_factory.mktemp("score-claims")
    bundle = root / "bundle"
    try:
        _scan_groups(root, "MLKEM1024:MLKEM768", bundle=bundle, key_algorithm="ML-DSA-87")
    finally:
        (root / "server.key").unlink(missing_ok=True)
    return bundle
