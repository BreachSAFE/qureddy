# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""CycloneDX 1.7 certificate fields absent from the pinned Python model."""

from __future__ import annotations

from typing import Any

from qureddy.core.certificate import certificate_sha256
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
    fingerprint = certificate_sha256(certificate_pem)
    if fingerprint is None:
        return
    certificate = _certificate_component(payload, CERTIFICATE_REF)
    if certificate is None:
        return
    properties = _certificate_properties(certificate)
    if properties is None:
        return
    properties["fingerprint"] = {
        "alg": "SHA-256",
        "content": fingerprint,
    }


def patch_certificate_fields(
    payload: dict[str, Any], certificates: tuple[tuple[str, str, str | None], ...]
) -> None:
    """Patch native serial/fingerprint fields for every observed certificate."""
    components = _certificate_components(payload)
    for reference, serial, certificate_pem in certificates:
        component = components.get(reference)
        if not isinstance(component, dict):
            continue
        properties = _certificate_properties(component)
        if properties is None:
            continue
        properties["serialNumber"] = serial
        if fingerprint := certificate_sha256(certificate_pem):
            properties["fingerprint"] = {
                "alg": "SHA-256",
                "content": fingerprint,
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
