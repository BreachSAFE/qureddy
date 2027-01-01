# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Keep Python runtime pins and active instructions consistent with the package."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

import yaml
from packaging.version import Version

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
FLOOR = Version("3.15")


def test_package_lock_and_release_python_agree() -> None:
    """A stale lock or release recipe must fail before a build is attempted."""
    config = tomllib.loads((ROOT / "pyproject.toml").read_text())
    project = config["project"]
    assert config["tool"]["mypy"]["python_version"] == str(FLOOR)
    locked = tomllib.loads((ROOT / "uv.lock").read_text())
    assert project["requires-python"] == locked["requires-python"] == f">={FLOOR}"
    local = next(pkg for pkg in locked["package"] if pkg["name"] == project["name"])
    assert local["version"] == project["version"]
    recipe = (ROOT / "justfile").read_text().split("\nrelease-gate:", 1)[1].splitlines()[1]
    version = Version(recipe.split("--python ", 1)[1].split()[0])
    assert version == Version("3.15.3")


def test_runtime_dependency_matches_pinned_image() -> None:
    """The mirror must fetch the same Python image as the Docker build."""
    pins = json.loads((ROOT / "third_party" / "dependencies.lock.json").read_bytes())
    runtime = pins["dependencies"]["python-runtime"]
    image = f"{runtime['reference']}@{runtime['digest']}"
    assert f"ARG PYTHON_RUNTIME_IMAGE={image}" in (ROOT / "Dockerfile").read_text().splitlines()
    assert Version(runtime["reference"].split(":")[1].split("-")[0]) >= FLOOR


def test_active_guidance_and_workflows_have_no_obsolete_python_pins() -> None:
    """Catch lower interpreter examples, including pipx commands and CI audit paths."""
    paths = [
        ROOT / name
        for name in ("AGENTS.md", "README.md", "CONTRIBUTING.md", "tests/fuzz/README.md")
    ]
    paths.extend(WORKFLOWS.glob("*.yml"))
    for section in (
        "getting-started",
        "scans",
        "engineering",
        "architecture",
        "reports",
        "concepts",
        "reference",
        "masterclasses",
    ):
        guides = list((ROOT / "docs" / section).rglob("*.md"))
        assert guides, f"No Markdown guides found under docs/{section}"
        paths.extend(guides)
    pins = re.compile(
        r"(?:python(?:-version)?|\bpy|--python|/lib/python)[ @:=`'\"v>+-]*(3\.\d+(?:\.\d+)?)",
        re.IGNORECASE,
    )
    stale = [
        f"{path.relative_to(ROOT)}:{number} {version}"
        for path in paths
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        for version in pins.findall(line)
        if Version(version) < FLOOR
    ]
    assert not stale, stale


def test_workflow_checks_run_after_python_setup() -> None:
    """Even the first check must use the selected Python instead of the runner default."""
    for workflow in WORKFLOWS.glob("*.yml"):
        jobs = yaml.safe_load(workflow.read_text(encoding="utf-8"))["jobs"]
        for name, job in jobs.items():
            configured = False
            for step in job.get("steps", []):
                if step.get("uses", "").startswith("actions/setup-python@"):
                    assert step["with"]["python-version"] == "3.15.3", (workflow, name)
                    configured = True
                command = step.get("run", "")
                if re.search(r"(?:^|[\s(])python3?\s", command, re.MULTILINE):
                    assert configured, (workflow, name, command)
