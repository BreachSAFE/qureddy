# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""CycloneDX 1.7 certificate fields absent from the pinned Python model."""

from __future__ import annotations

import base64
import hashlib
import re
from typing import TYPE_CHECKING, Any

from qureddy.output.cbom_components import CERTIFICATE_REF

if TYPE_CHECKING:
    from qureddy.core.certificate import CertificateObservation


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
    der = _certificate_der(certificate_pem)
    if der is None:
        return
    certificate = _certificate_component(payload, CERTIFICATE_REF)
    if certificate is None:
        return
    properties = _certificate_properties(certificate)
    if properties is None:
        return
    properties["fingerprint"] = {
        "alg": "SHA-256",
        "content": hashlib.sha256(der).hexdigest(),
    }


def patch_certificate_fields(
    payload: dict[str, Any],
    certificates: tuple[tuple[str, CertificateObservation, str | None], ...],
) -> None:
    """Patch the native fields missing from the installed certificate serializer."""
    components = _certificate_components(payload)
    for reference, certificate, certificate_pem in certificates:
        component = components.get(reference)
        if not isinstance(component, dict):
            continue
        properties = _certificate_properties(component)
        if properties is None:
            continue
        properties["serialNumber"] = certificate.serial
        if certificate.key_usage:
            properties["certificateExtensions"] = [
                {
                    "commonExtensionName": "keyUsage",
                    "commonExtensionValue": ",".join(certificate.key_usage),
                }
            ]
        der = _certificate_der(certificate_pem)
        if der is not None:
            properties["fingerprint"] = {
                "alg": "SHA-256",
                "content": hashlib.sha256(der).hexdigest(),
            }


def _certificate_components(payload: dict[str, Any]) -> dict[Any, Any]:
    return {
        component.get("bom-ref"): component
        for component in payload.get("components", [])
        if isinstance(component, dict)
    }


def _certificate_component(payload: dict[str, Any], reference: str) -> dict[str, Any] | None:
    component = _certificate_components(payload).get(reference)
    return component if isinstance(component, dict) else None


def _certificate_properties(component: dict[str, Any]) -> dict[str, Any] | None:
    crypto = component.get("cryptoProperties")
    if not isinstance(crypto, dict):
        return None
    properties = crypto.get("certificateProperties")
    return properties if isinstance(properties, dict) else None


def _certificate_der(certificate_pem: str | None) -> bytes | None:
    if not certificate_pem:
        return None
    encoded = re.search(
        r"-----BEGIN CERTIFICATE-----(?P<body>.*?)-----END CERTIFICATE-----",
        certificate_pem,
        re.DOTALL,
    )
    if encoded is None:
        return None
    try:
        return base64.b64decode("".join(encoded.group("body").split()), validate=True)
    except ValueError:
        return None
