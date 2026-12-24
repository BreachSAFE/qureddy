# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Check public identity across package metadata, CLI help and the image."""

from __future__ import annotations

import tomllib
from pathlib import Path

import qureddy._branding as branding_module
import qureddy.cli as cli_module
from qureddy import __version__
from qureddy._branding import (
    DESCRIPTION,
    HEADER,
    LICENSE_NAME,
    PROJECT_NAME,
    PROJECT_URL,
    PUBLIC_DOMAIN,
    SOURCE_URL,
    VERSION_BANNER,
)


def test_project_name_is_breachsafe_qureddy() -> None:
    """Pin the public name used in the CLI."""
    assert PROJECT_NAME == "BreachSAFE QuReddy"


def test_public_domain_remains_organization_domain() -> None:
    """Keep the project link and organization domain separate."""
    assert PUBLIC_DOMAIN == "breachsafe.io"
    assert PROJECT_URL == SOURCE_URL


def test_source_url_is_breachsafe_qureddy() -> None:
    """Use the public repository for support and source links."""
    assert SOURCE_URL == "https://github.com/breachsafe/qureddy"


def test_use_and_sharing_license_matches_distributions() -> None:
    """Keep the SPDX identifier and license text consistent in shipped copies."""
    root = Path(__file__).resolve().parents[1]
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert project["license"] == LICENSE_NAME == "LicenseRef-QuReddy-1.0"
    license_file = root / "LICENSES" / f"{LICENSE_NAME}.txt"
    assert license_file.read_bytes() == (root / "LICENSE").read_bytes()
    assert LICENSE_NAME in (root / "NOTICE").read_text(encoding="utf-8")
    labels = (root / "Dockerfile").read_text(encoding="utf-8").splitlines()
    assert any(
        "org.opencontainers.image.licenses=" in line and LICENSE_NAME in line for line in labels
    )


def test_public_description_matches_package_and_image() -> None:
    """Users should see the same export destinations in help and metadata."""
    root = Path(__file__).resolve().parents[1]
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert project["description"] == DESCRIPTION
    assert f'org.opencontainers.image.description="{DESCRIPTION}"' in (
        root / "Dockerfile"
    ).read_text(encoding="utf-8")
    for term in ("QuScore", "CycloneDX", "CBOM", "Nuclei", "DefectDojo"):
        assert term in DESCRIPTION


def test_version_banner_uses_canonical_version() -> None:
    """Show the installed version and support link on one line."""
    assert __version__ in VERSION_BANNER
    assert PROJECT_NAME in VERSION_BANNER
    assert PROJECT_URL in VERSION_BANNER
    assert " -- " in VERSION_BANNER, "expected '--' separator (not em-dash)"


def test_console_header_uses_canonical_version() -> None:
    """Keep Rich reports identifiable when they are shared."""
    assert __version__ in HEADER
    assert "BreachSAFE" in HEADER
    assert "QuReddy" in HEADER


def test_cli_module_re_exports_canonical_branding() -> None:
    """Ensure CLI consumers read the same branding constants."""
    assert cli_module.PROJECT_NAME is branding_module.PROJECT_NAME
    assert cli_module.VERSION_BANNER is branding_module.VERSION_BANNER
