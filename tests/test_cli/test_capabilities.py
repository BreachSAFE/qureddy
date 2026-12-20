# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Contract tests for the target-free runtime capability command."""

from __future__ import annotations

import json

from typer.testing import CliRunner

from qureddy import __version__
from qureddy._branding import PROJECT_NAME, SOURCE_URL, VERSION_BANNER
from qureddy.cli import app
from qureddy.cli import capabilities as capabilities_cli
from qureddy.core.errors import LocalOpenSSLBroken, LocalOpenSSLMissing
from qureddy.core.models import FailureCategory, OpenSSLDependency
from qureddy.scanners.tls.openssl_probe.capability import OpenSSLInventories

_RUNNER = CliRunner()


def _dependency() -> OpenSSLDependency:
    return OpenSSLDependency(
        path="/fixture/openssl",
        version="3.5.7",
        supports_tls13_groups=True,
        supports_x25519mlkem768=True,
    )


def _inventories() -> OpenSSLInventories:
    return OpenSSLInventories(
        kex_groups=("X25519MLKEM768", "x25519"),
        signature_algorithms=("ED25519", "ECDSA"),
    )


def test_capabilities_json_is_target_free_and_includes_provenance(monkeypatch) -> None:
    calls: list[tuple[str | None, int]] = []

    def resolve(explicit: str | None, *, timeout_seconds: int):
        calls.append((explicit, timeout_seconds))
        return "/fixture/openssl", _dependency()

    monkeypatch.setattr(capabilities_cli, "resolve_openssl_with_capability", resolve)
    monkeypatch.setattr(
        capabilities_cli, "probe_inventories", lambda *_args, **_kwargs: _inventories()
    )

    result = _RUNNER.invoke(
        app,
        ["capabilities", "--format", "json", "--openssl", "/fixture/openssl", "--timeout", "7"],
    )

    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == {
        "schema_version": "qureddy.capabilities.v1",
        "target_free": True,
        "status": "ready",
        "qureddy": {
            "name": PROJECT_NAME,
            "version": __version__,
            "source_url": SOURCE_URL,
        },
        "openssl": {
            "name": "openssl",
            "path": "/fixture/openssl",
            "version": "3.5.7",
            "supports_tls13_groups": True,
            "supports_x25519mlkem768": True,
            "failure_category": None,
        },
        "scanner": {
            "kex_groups": ["X25519MLKEM768", "x25519"],
            "signature_algorithms": ["ED25519", "ECDSA"],
        },
    }
    assert calls == [("/fixture/openssl", 7)]


def test_capabilities_text_is_the_default_output(monkeypatch) -> None:
    monkeypatch.setattr(
        capabilities_cli,
        "resolve_openssl_with_capability",
        lambda explicit, *, timeout_seconds: ("/fixture/openssl", _dependency()),
    )
    monkeypatch.setattr(
        capabilities_cli, "probe_inventories", lambda *_args, **_kwargs: _inventories()
    )

    result = _RUNNER.invoke(app, ["capabilities"])

    assert result.exit_code == 0, result.output
    assert result.stdout.splitlines() == [
        f"{PROJECT_NAME} {__version__}",
        "OpenSSL: 3.5.7",
        "Path: /fixture/openssl",
        "TLS 1.3 groups: yes",
        "X25519MLKEM768: yes",
        "KEX groups: X25519MLKEM768, x25519",
        "Signature algorithms: ED25519, ECDSA",
    ]


def test_capabilities_json_reports_local_dependency_failure(monkeypatch) -> None:
    dependency = OpenSSLDependency(
        failure_category=FailureCategory.LOCAL_OPENSSL_MISSING,
    )

    def fail(explicit, *, timeout_seconds):
        raise LocalOpenSSLMissing("fixture OpenSSL is missing", dependency=dependency)

    monkeypatch.setattr(capabilities_cli, "resolve_openssl_with_capability", fail)

    result = _RUNNER.invoke(app, ["capabilities", "--format", "json"])

    assert result.exit_code == 3
    payload = json.loads(result.stdout)
    assert payload["status"] == "failed"
    assert payload["target_free"] is True
    assert payload["openssl"]["failure_category"] == "local_openssl_missing"
    assert payload["scanner"] == {"kex_groups": None, "signature_algorithms": None}
    assert "fixture OpenSSL is missing" in result.stderr


def test_capabilities_text_reports_local_dependency_failure(monkeypatch) -> None:
    dependency = OpenSSLDependency(
        failure_category=FailureCategory.LOCAL_OPENSSL_MISSING,
    )

    def fail(explicit, *, timeout_seconds):
        raise LocalOpenSSLMissing("fixture OpenSSL is missing", dependency=dependency)

    monkeypatch.setattr(capabilities_cli, "resolve_openssl_with_capability", fail)

    result = _RUNNER.invoke(app, ["capabilities"])

    assert result.exit_code == 3
    assert "Failure category: local_openssl_missing" in result.stdout
    assert "KEX groups: unavailable" in result.stdout
    assert "Signature algorithms: unavailable" in result.stdout
    assert "fixture OpenSSL is missing" in result.stderr


def test_capabilities_json_reports_inventory_failure(monkeypatch) -> None:
    dependency = _dependency()
    inventory_dependency = dependency.model_copy(
        update={"failure_category": FailureCategory.LOCAL_OPENSSL_BROKEN}
    )

    monkeypatch.setattr(
        capabilities_cli,
        "resolve_openssl_with_capability",
        lambda explicit, *, timeout_seconds: (dependency.path, dependency),
    )

    def fail(*_args, **_kwargs):
        raise LocalOpenSSLBroken("list command failed", dependency=inventory_dependency)

    monkeypatch.setattr(capabilities_cli, "probe_inventories", fail)

    result = _RUNNER.invoke(app, ["capabilities", "--format", "json"])

    assert result.exit_code == 3
    payload = json.loads(result.stdout)
    assert payload["status"] == "failed"
    assert payload["openssl"]["path"] == "/fixture/openssl"
    assert payload["openssl"]["failure_category"] == "local_openssl_broken"
    assert payload["scanner"] == {"kex_groups": None, "signature_algorithms": None}
    assert "list command failed" in result.stderr


def test_version_behavior_is_unchanged() -> None:
    result = _RUNNER.invoke(app, ["--version"])

    assert result.exit_code == 0
    assert result.stdout.strip() == VERSION_BANNER
