# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Format flags -> output selection -> destination contracts before any collection."""

from __future__ import annotations

from pathlib import Path

import pytest
import typer

from qureddy.cli._bundle import REPORT_NAMES
from qureddy.cli._options import SelectedFiles, select_output
from qureddy.core.models import OutputFormat


def test_all_exporters_have_distinct_paths_except_rich_alias() -> None:
    """Adding an exporter must never cause another artifact to be replaced."""
    assert set(REPORT_NAMES) == set(OutputFormat)
    assert REPORT_NAMES[OutputFormat.RICH] == REPORT_NAMES[OutputFormat.RICH4]
    assert len(set(REPORT_NAMES.values())) == len(OutputFormat) - 1


def test_single_output_retains_filename_and_accepts_existing_directory(tmp_path: Path) -> None:
    """A new path for one format still names a file, regardless of its suffix."""
    path = tmp_path / "report"
    assert select_output([OutputFormat.PDF], path, None) == (OutputFormat.PDF, path)
    assert not path.exists()
    assert select_output([OutputFormat.PDF], tmp_path, None) == (
        SelectedFiles((OutputFormat.PDF,), tmp_path),
        None,
    )


def test_selection_deduplicates_before_publication(tmp_path: Path) -> None:
    """Keep request order and write each destination exactly once."""
    destination = tmp_path / "new" / "reports"
    requested = [OutputFormat.RICH, OutputFormat.CSV, OutputFormat.RICH4, OutputFormat.CSV]
    selection, file = select_output(requested, destination, None)
    assert selection == SelectedFiles((OutputFormat.RICH4, OutputFormat.CSV), destination)
    assert destination.is_dir()
    assert file is None


def test_bundle_and_implicit_destinations_remain_distinct(tmp_path: Path) -> None:
    """Only an explicit --output-dir adds the standard artifacts and manifest."""
    formats = [OutputFormat.PDF, OutputFormat.HTML]
    assert select_output(formats, None, None) == (SelectedFiles(tuple(formats), Path()), None)
    assert select_output(formats, None, tmp_path) == (SelectedFiles(tuple(formats), None), None)


def test_multiple_formats_reject_an_existing_file_before_scanning() -> None:
    """The final flag cannot win and silently overwrite a file supplied to -o."""
    with pytest.raises(typer.Exit) as exc:
        select_output([OutputFormat.JSON, OutputFormat.SARIF], Path(__file__), None)
    assert exc.value.exit_code == 4
