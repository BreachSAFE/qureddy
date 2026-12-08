# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Compatibility parsing and argv coverage for the OpenSSL 1.0 lane."""

from __future__ import annotations

from pathlib import Path

from qureddy.core.errors import QureddyError
from qureddy.scanners.tls.legacy_probe import (
    _LEGACY_CIPHERSUITE,
    _candidate_ciphers,
    probe_legacy_protocol,
)
from qureddy.scanners.tls.openssl_probe import resolver


def test_legacy_openssl_cipher_line_is_parsed() -> None:
    output = "New, TLSv1/SSLv3, Cipher is RC4-SHA\n"
    match = _LEGACY_CIPHERSUITE.search(output)
    assert match is not None
    assert match.group("cipher") == "RC4-SHA"


def test_modern_and_legacy_cipher_profiles_use_different_security_suffixes(monkeypatch) -> None:
    calls: list[list[str]] = []

    def fake_run(args, *, event_prefix, timeout_seconds):
        calls.append(args)
        return type("Completed", (), {"returncode": 0, "stdout": "RC4-SHA", "stderr": ""})()

    monkeypatch.setattr("qureddy.scanners.tls.legacy_probe._run_openssl", fake_run)
    _candidate_ciphers("/modern/openssl", "-tls1", timeout_seconds=1)
    _candidate_ciphers("/legacy/openssl", "-tls1", timeout_seconds=1, legacy_compat=True)
    assert calls[0][-1].endswith("@SECLEVEL=0")
    assert not calls[1][-1].endswith("@SECLEVEL=0")


def test_legacy_runtime_resolver_accepts_1_0_2u(tmp_path: Path, monkeypatch) -> None:
    binary = tmp_path / "openssl"
    binary.write_text("fixture")
    binary.chmod(0o755)
    monkeypatch.setattr(
        resolver, "run_openssl", lambda *_args, **_kwargs: "OpenSSL 1.0.2u 20 Dec 2019"
    )
    path, dependency = resolver.resolve_legacy_openssl(str(binary), timeout_seconds=1)
    assert path == str(binary)
    assert dependency.version == "1.0.2u"


def test_legacy_runtime_resolver_records_missing_when_binary_fails(
    tmp_path: Path, monkeypatch
) -> None:
    binary = tmp_path / "openssl"
    binary.write_text("fixture")
    binary.chmod(0o755)

    def broken(*_args, **_kwargs):
        raise QureddyError("fixture failure")

    monkeypatch.setattr(resolver, "run_openssl", broken)
    path, dependency = resolver.resolve_legacy_openssl(str(binary), timeout_seconds=1)
    assert path is None
    assert dependency.failure_category is not None


def test_native_fallback_merges_with_openssl_sweep(monkeypatch) -> None:
    monkeypatch.setattr(
        "qureddy.scanners.tls.legacy_probe._enumerate_ciphers",
        lambda *_args, **_kwargs: (["AES128-SHA"], False, True),
    )
    monkeypatch.setattr(
        "qureddy.scanners.tls.legacy_probe.probe_excluded_suites",
        lambda *_args, **_kwargs: (("RC4-SHA", "AES128-SHA"), True),
    )

    result = probe_legacy_protocol(
        "/openssl",
        "example.com",
        443,
        "example.com",
        "-tls1",
        "TLSv1",
        timeout_seconds=1,
        native_fallback=True,
    )

    assert result.accepted_ciphers == ("AES128-SHA", "RC4-SHA")
    assert result.probe_incomplete is True
