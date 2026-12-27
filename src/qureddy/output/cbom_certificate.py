# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""CycloneDX 1.7 certificate fields absent from the pinned Python model."""

from __future__ import annotations

from typing import Any


def patch_certificate_fields(
    payload: dict[str, Any], certificates: tuple[tuple[str, str, str | None], ...]
) -> None:
    """Patch native serial/fingerprint fields for every observed certificate."""
    components = _certificate_components(payload)
    for reference, serial, fingerprint in certificates:
        component = components.get(reference)
        if not isinstance(component, dict):
            continue
        properties = _certificate_properties(component)
        if properties is None:
            continue
        properties["serialNumber"] = serial
        if fingerprint:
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


def _certificate_properties(component: dict[str, Any]) -> dict[str, Any] | None:
    crypto = component.get("cryptoProperties")
    if not isinstance(crypto, dict):
        return None
    properties = crypto.get("certificateProperties")
    return properties if isinstance(properties, dict) else None
