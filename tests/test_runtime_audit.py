# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Exercise the package job's audit coverage check without contacting PyPI."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from textwrap import dedent

import pytest

_WHEEL = {"name": "breachsafe-qureddy", "skip_reason": "unpublished candidate"}
_DEPENDENCY = {"name": "typer", "version": "1.0", "vulns": []}


@pytest.mark.parametrize(
    ("rows", "expected_exit", "reason"),
    [
        ([], 1, "did not find"),
        ([_DEPENDENCY], 1, "did not find"),
        ([_WHEEL, {"name": "pip", "vulns": []}], 1, "checked zero"),
        ([_WHEEL, {"name": "typer", "skip_reason": "unavailable"}], 1, "checked zero"),
        ([_WHEEL, _DEPENDENCY], 0, "Audited 1"),
    ],
    ids=["empty", "missing-wheel", "only-pip", "skipped-dependency", "audited"],
)
def test_runtime_audit_requires_wheel_and_checked_dependencies(
    tmp_path: Path, rows: list[dict[str, object]], expected_exit: int, reason: str
) -> None:
    """Run the workflow check itself against pip-audit's JSON report shape (#1458)."""
    workflow = Path(".github/workflows/ci.yml").read_text(encoding="utf-8")
    audit = workflow.split("Audit wheel runtime dependencies only", 1)[1].split(
        "\n      - name:", 1
    )[0]
    assert "site_packages=$(runtime/bin/python -c" in audit
    assert 'sysconfig.get_path("purelib")' in audit
    assert '--path "$site_packages"' in audit
    check = dedent(audit.split("runtime/bin/python - <<'PY'\n", 1)[1]).split("\nPY", 1)[0]
    report = tmp_path / "runtime-audit.json"
    report.write_text(json.dumps({"dependencies": rows, "fixes": []}), encoding="utf-8")
    result = subprocess.run(  # noqa: S603 - fixed interpreter and repository workflow.
        [sys.executable, "-c", check],
        cwd=tmp_path,
        timeout=10,
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == expected_exit, result.stderr
    assert reason in (result.stderr if expected_exit else result.stdout)
