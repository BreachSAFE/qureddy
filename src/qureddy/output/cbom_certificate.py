# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""CycloneDX 1.7 certificate fields absent from the pinned Python model."""

from __future__ import annotations

import base64
import hashlib
import re
from typing import Any

from qureddy.output.cbom_components import CERTIFICATE_REF


def patch_certificate_serial(payload: dict[str, Any], certificate_serial: str) -> None:
    """Patch the certificate serial field absent from the pinned model."""
    certificate = next(
        component
        for component in payload["components"]
        if component.get("bom-ref") == CERTIFICATE_REF
    )
    certificate["cryptoProperties"]["certificateProperties"]["serialNumber"] = certificate_serial


def patch_certificate_fingerprint(payload: dict[str, Any], certificate_pem: str | None) -> None:
    """Add the native CycloneDX SHA-256 certificate fingerprint when captured."""
    if not certificate_pem:
        return
    encoded = re.search(
        r"-----BEGIN CERTIFICATE-----(?P<body>.*?)-----END CERTIFICATE-----",
        certificate_pem,
        re.DOTALL,
    )
    if encoded is None:
        return
    try:
        der = base64.b64decode("".join(encoded.group("body").split()), validate=True)
    except ValueError:
        return
    certificate = next(
        component
        for component in payload["components"]
        if component.get("bom-ref") == CERTIFICATE_REF
    )
    certificate["cryptoProperties"]["certificateProperties"]["fingerprint"] = {
        "alg": "SHA-256",
        "content": hashlib.sha256(der).hexdigest(),
    }
