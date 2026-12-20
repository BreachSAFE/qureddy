# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Live network tests against the canonical authorized targets.

Per docs/contributors/coding-rules.md Rule 9.4 these run as part of the default
suite. pytest-rerunfailures absorbs transient internet hiccups
(3 retries, 1s delay; configured globally in pyproject.toml).
"""

from __future__ import annotations

import os
import shutil

import pytest

from qureddy.core.errors import LocalOpenSSLMissing
from qureddy.core.models import ObservationType, Readiness
from qureddy.core.targets import parse_target
from qureddy.scanners.tls.openssl_probe import probe_capability, resolve_openssl_path
from qureddy.scanners.tls.scanner import TLSScanner


def _openssl_path() -> str:
    """Resolve a real, exact OpenSSL 3.5.7 LTS binary that supports X25519MLKEM768.

    Order: guarded Homebrew openssl@3.5 candidate → `QUREDDY_OPENSSL` → `PATH`.
    Every candidate must pass the exact-version capability gate. Live tests fail
    if no capable binary is present. CI provisions the dependency explicitly,
    and a missing prerequisite must remain visible.
    """
    candidates = [
        "/opt/homebrew/opt/openssl@3.5/bin/openssl",
        os.environ.get("QUREDDY_OPENSSL"),
        shutil.which("openssl"),
    ]
    for candidate in candidates:
        if candidate and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            try:
                resolved = resolve_openssl_path(candidate)
            except LocalOpenSSLMissing:
                continue
            try:
                dep = probe_capability(resolved)
            except (LocalOpenSSLMissing, OSError):  # fmt: skip
                continue
            if dep.failure_category is None and dep.supports_x25519mlkem768:
                return resolved
    pytest.fail(
        "no exact OpenSSL 3.5.7 LTS binary with X25519MLKEM768 found "
        "(provide a verified exact 3.5.7 build via QUREDDY_OPENSSL; do not rely "
        "on an unverified moving 3.5.x channel)",
    )
    raise RuntimeError("unreachable")


@pytest.fixture
def scanner() -> TLSScanner:
    return TLSScanner(openssl_path=_openssl_path())


def test_pq_cloudflareresearch_hybrid(scanner: TLSScanner) -> None:
    """UC1: Cloudflare's mutable endpoint must negotiate the hybrid group."""
    target = parse_target("pq.cloudflareresearch.com")
    result = scanner.scan(target)
    hybrid_findings = [
        finding for finding in result.findings if finding.rule_id == "tls.hybrid.negotiated_pq"
    ]
    assert hybrid_findings
    assert hybrid_findings[0].negotiated_group == "X25519MLKEM768"


def test_example_com_classical_control_fires(scanner: TLSScanner) -> None:
    """UC2: example.com's classical control probe must produce a
    quantum_vulnerable finding.

    Note: as of 2026-04, Cloudflare-fronted endpoints (including
    example.com) negotiate hybrid by default when offered, so the
    HYBRID probe also succeeds. The use case requires that the
    classical X25519 result is reported as quantum_vulnerable, not
    that hybrid is absent. This assertion checks exactly that.
    """
    target = parse_target("example.com")
    result = scanner.scan(target)
    assert any(
        f.rule_id == "tls.classical.negotiated_x25519"
        and f.readiness is Readiness.QUANTUM_VULNERABLE
        for f in result.findings
    )


def test_one_one_one_one_with_sni(scanner: TLSScanner) -> None:
    """UC3: scanning 1.1.1.1:443 with --sni one.one.one.one normalizes
    correctly and produces a valid result without a usage error."""
    target = parse_target("1.1.1.1:443", sni_override="one.one.one.one")
    assert target.host == "1.1.1.1"
    assert target.sni == "one.one.one.one"
    result = scanner.scan(target)
    assert result.summary.target == "tls://1.1.1.1:443"


def test_tls12_only_server_declines_tls13_groups(scanner: TLSScanner) -> None:
    """UC5: a TLS 1.2-only server declines forced TLS 1.3 groups (#868).

    The endpoint forces TLS 1.2 only. Its alert-40 responses are capability
    evidence, not scanner failures; the optional TLS 1.3 probes are recorded
    as not offered while the scan remains completed.
    """
    target = parse_target("tls-v1-2.badssl.com:1012")
    result = scanner.scan(target)
    assert result.summary.failure_category is None
    assert any(
        evidence.observation_type is ObservationType.NOT_OFFERED for evidence in result.evidence
    )
    assert not any(f.rule_id == "tls.hybrid.probe_failed" for f in result.findings)


def test_www_cloudflare_completes_within_timeout(scanner: TLSScanner) -> None:
    """Cloudflare returns negotiated protocol, cipher, and certificate evidence."""
    target = parse_target("www.cloudflare.com")
    result = scanner.scan(target)
    assert result.summary.failure_category is None
    assert any(evidence.protocol_version for evidence in result.evidence)
    assert any(evidence.cipher_suite for evidence in result.evidence)
    assert any(
        evidence.certificate is not None and evidence.certificate.signature_algorithm
        for evidence in result.evidence
    )


def test_www_google_completes_within_timeout(scanner: TLSScanner) -> None:
    """Google returns negotiated protocol, cipher, and certificate evidence."""
    target = parse_target("www.google.com")
    result = scanner.scan(target)
    assert result.summary.failure_category is None
    assert any(evidence.protocol_version for evidence in result.evidence)
    assert any(evidence.cipher_suite for evidence in result.evidence)
    assert any(
        evidence.certificate is not None and evidence.certificate.signature_algorithm
        for evidence in result.evidence
    )
