# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Public identity shared by CLI help, version banners and Rich reports."""

from __future__ import annotations

from qureddy import __version__ as _qureddy_version

PROJECT_NAME = "BreachSAFE QuReddy"
PUBLIC_DOMAIN = "breachsafe.io"
SOURCE_URL = "https://github.com/breachsafe/qureddy"
# Link users to the canonical source repository from CLI banners and help.
PROJECT_URL = SOURCE_URL
LICENSE_NAME = "LicenseRef-QuReddy-1.0"
PROJECT_VERSION = _qureddy_version

DESCRIPTION = (
    "Cryptography inventory and post-quantum readiness with QuScore, "
    "Nuclei JSONL for DefectDojo and CycloneDX CBOM export"
)

VERSION_BANNER = f"{PROJECT_NAME} {PROJECT_VERSION} -- {PROJECT_URL}"
HEADER = f"QuReddy {PROJECT_VERSION} by BreachSAFE · {PROJECT_URL}"
