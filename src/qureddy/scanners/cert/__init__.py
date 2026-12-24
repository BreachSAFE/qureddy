# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Offline X.509 certificate file scanning."""

from __future__ import annotations

from qureddy.scanners.cert.scanner import CertificateScanner, scan_certificates

__all__ = ["CertificateScanner", "scan_certificates"]
