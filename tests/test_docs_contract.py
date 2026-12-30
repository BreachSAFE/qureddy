# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Regression test for QuReddy's repository-local documentation contract."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType


def _load_docs_check() -> ModuleType:
    path = Path(__file__).parents[1] / "scripts" / "check_docs.py"
    spec = importlib.util.spec_from_file_location("check_docs", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["check_docs"] = module
    spec.loader.exec_module(module)
    return module


def test_first_party_documentation_contract() -> None:
    """Every tracked first-party document has a numbered contents list and valid anchors."""
    assert _load_docs_check().main() == 0


def test_page_moves_report_stale_links(tmp_path: Path) -> None:
    """Catch moved pages and renamed sections even when each page's own contents still work."""
    check = _load_docs_check()
    guide = tmp_path / "guide.md"
    target = tmp_path / "reference" / "cli.md"
    target.parent.mkdir()
    contents = "## Contents\n\n1. [Saved input](#saved-input)\n\n## Saved input\n"
    target.write_text(contents + "\n## Saved input\n", encoding="utf-8")
    guide.write_text(
        contents + "[Page](reference/cli.md) [Section](reference/cli.md#saved-input-1)\n"
        "[External](https://example.org/reference.md#other)\n"
        "```md\n[Example](missing.md)\n```\n"
        "[Moved](old.md)\n[Renamed](reference/cli.md#old-heading)\n",
        encoding="utf-8",
    )
    assert check.validate_documents(tmp_path, [guide, target]) == [
        "guide.md:11: missing page 'old.md'",
        "guide.md:12: unresolved section 'reference/cli.md#old-heading'",
    ]
