# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Target-free local runtime and dependency capability reporting."""

from __future__ import annotations

import json
from enum import Enum
from typing import Annotated, cast

import typer

from qureddy._branding import PROJECT_NAME, PROJECT_VERSION, SOURCE_URL
from qureddy.cli._errors import (
    EXIT_LOCAL_DEPENDENCY,
    _echo_operator_diagnostic,
    _fail,
)
from qureddy.cli._help import _NO_WRAP_CONTEXT_SETTINGS
from qureddy.cli.main import app
from qureddy.core.errors import _LocalOpenSSLProblem
from qureddy.core.models import FailureCategory, OpenSSLDependency
from qureddy.scanners.tls.openssl_probe.resolver import resolve_openssl_with_capability

_SCHEMA_VERSION = "qureddy.capabilities.v1"


class CapabilityFormat(str, Enum):
    """Supported renderings for the target-free capability response."""

    TEXT = "text"
    JSON = "json"


CapabilityOutputFormat = Annotated[
    CapabilityFormat,
    typer.Option(
        "--format",
        case_sensitive=False,
        help="Output format: text or json.",
    ),
]
CapabilityOpenSSLOpt = Annotated[
    str | None,
    typer.Option("--openssl", help="Path to an OpenSSL 3.5.x LTS binary."),
]
CapabilityTimeoutOpt = Annotated[
    int,
    typer.Option(
        "--timeout",
        min=1,
        max=300,
        help="Local OpenSSL capability probe timeout in seconds.",
    ),
]


def _payload(status: str, dependency: OpenSSLDependency) -> dict[str, object]:
    """Build the stable, target-free capability document."""
    return {
        "schema_version": _SCHEMA_VERSION,
        "target_free": True,
        "status": status,
        "qureddy": {
            "name": PROJECT_NAME,
            "version": PROJECT_VERSION,
            "source_url": SOURCE_URL,
        },
        "openssl": dependency.model_dump(mode="json"),
    }


def _emit_json(payload: dict[str, object]) -> None:
    """Write exactly one machine-readable document to stdout."""
    typer.echo(json.dumps(payload, ensure_ascii=True, separators=(",", ":")))


def _emit_text(payload: dict[str, object]) -> None:
    """Write a concise operator-facing capability summary."""
    qureddy = cast("dict[str, object]", payload["qureddy"])
    openssl = cast("dict[str, object]", payload["openssl"])
    typer.echo(f"{qureddy['name']} {qureddy['version']}")
    typer.echo(f"OpenSSL: {openssl['version'] or 'unavailable'}")
    typer.echo(f"Path: {openssl['path'] or 'unavailable'}")
    typer.echo(f"TLS 1.3 groups: {'yes' if openssl['supports_tls13_groups'] else 'no'}")
    typer.echo(f"X25519MLKEM768: {'yes' if openssl['supports_x25519mlkem768'] else 'no'}")
    if openssl["failure_category"] is not None:
        typer.echo(f"Failure category: {openssl['failure_category']}")


@app.command("capabilities", context_settings=_NO_WRAP_CONTEXT_SETTINGS)
def show_capabilities(
    output_format: CapabilityOutputFormat = CapabilityFormat.TEXT,
    openssl: CapabilityOpenSSLOpt = None,
    timeout: CapabilityTimeoutOpt = 30,
) -> None:
    """Report local QuReddy and OpenSSL capabilities without contacting a target."""
    try:
        _, dependency = resolve_openssl_with_capability(openssl, timeout_seconds=timeout)
    except _LocalOpenSSLProblem as exc:
        dependency = exc.dependency or OpenSSLDependency(
            failure_category=FailureCategory.LOCAL_OPENSSL_MISSING
        )
        payload = _payload("failed", dependency)
        if output_format is CapabilityFormat.JSON:
            _echo_operator_diagnostic(str(exc), machine_format=True)
            _emit_json(payload)
            raise typer.Exit(code=EXIT_LOCAL_DEPENDENCY) from None
        _emit_text(payload)
        _fail(str(exc), EXIT_LOCAL_DEPENDENCY)

    payload = _payload("ready", dependency)
    if output_format is CapabilityFormat.JSON:
        _emit_json(payload)
    else:
        _emit_text(payload)
