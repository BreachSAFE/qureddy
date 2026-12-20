# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Regression coverage for STARTTLS transport identity projections."""

from __future__ import annotations

import io
from typing import TYPE_CHECKING, Any

from qureddy.core.vocabulary import StartTLSMode
from qureddy.output.cbom import build_cbom_payload
from qureddy.output.markdown import render_markdown
from tests._cbom_fixtures import _build_result
from tests.test_ssh_scanner import _run

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult


def _result_with_mode(mode: StartTLSMode | None) -> ScanResult:
    """Return the deterministic TLS fixture with the requested transport mode."""
    result = _build_result()
    target = result.target.model_copy(update={"starttls_mode": mode})
    return result.model_copy(update={"target": target})


def _protocol_components(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Return protocol components from a rendered CBOM payload."""
    return [
        component
        for component in payload["components"]
        if component.get("cryptoProperties", {}).get("assetType") == "protocol"
    ]


def _properties(component: dict[str, Any]) -> dict[str, str]:
    """Index a component's CycloneDX properties by name."""
    return {item["name"]: item["value"] for item in component.get("properties", [])}


def test_starttls_and_direct_transport_identity_is_consistent() -> None:
    """Record upgrade identity and explicit direct TLS identity without port guesses."""
    starttls_result = _result_with_mode(StartTLSMode.SMTP)
    starttls_payload = build_cbom_payload(starttls_result, reproducible=True)
    starttls_components = _protocol_components(starttls_payload)

    assert starttls_components
    for component in starttls_components:
        properties = _properties(component)
        assert properties["qureddy:transport_mode"] == "smtp"
        assert properties["qureddy:starttls_mode"] == "smtp"

    markdown = io.StringIO()
    render_markdown(starttls_result, markdown)
    assert "- transport_mode: smtp" in markdown.getvalue()
    assert "- starttls_mode: smtp" in markdown.getvalue()

    direct_result = _result_with_mode(None)
    direct_payload = build_cbom_payload(direct_result, reproducible=True)
    direct_components = _protocol_components(direct_payload)

    assert direct_components
    for component in direct_components:
        properties = _properties(component)
        assert properties["qureddy:transport_mode"] == "direct"
        assert "qureddy:starttls_mode" not in properties

    markdown = io.StringIO()
    render_markdown(direct_result, markdown)
    assert "- transport_mode: direct" in markdown.getvalue()
    assert "- starttls_mode:" not in markdown.getvalue()


def test_transport_identity_is_tls_only() -> None:
    """Do not attach TLS transport identity to another protocol asset."""
    result = _run(("curve25519-sha256",), ("ssh-ed25519",))
    components = _protocol_components(build_cbom_payload(result, reproducible=True))
    assert components
    for component in components:
        assert "qureddy:transport_mode" not in _properties(component)
        assert "qureddy:starttls_mode" not in _properties(component)
    markdown = io.StringIO()
    render_markdown(result, markdown)
    assert "transport_mode" not in markdown.getvalue()
