# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Tests for qureddy.scanners.tls.cert_probe (rapid-prototype module).

Written test-first against the python-oss-crypto-reviewer REJECT verdict
on the prowler-rapid-prototype branch: cert_probe.py had zero exception
handling for subprocess.TimeoutExpired / FileNotFoundError. These tests
must fail before the fix lands and pass after.
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from qureddy.core.errors import CertificateParseError, LocalOpenSSLBroken, LocalOpenSSLMissing
from qureddy.scanners.tls._net import build_connect_target
from qureddy.scanners.tls.cert_probe import (
    _certificate_text_details,
    _public_key_sha256,
    fetch_certificate_pem,
    parse_certificate,
)
from qureddy.scanners.tls.connection import StartTLSMode

FIXTURE_PEM = (Path(__file__).parent / "fixtures" / "certs" / "self_signed.pem").read_text()


def _x509_fixture(
    _openssl_path: str,
    _pem: str,
    flag: str,
    *,
    timeout_seconds: int,
) -> str:
    """Return deterministic OpenSSL x509 output without invoking a binary."""
    del timeout_seconds
    outputs = {
        "-subject": "subject=CN = test.example.invalid",
        "-issuer": "issuer=CN = test.example.invalid",
        "-dates": "notBefore=Jul 1 00:00:00 2026 GMT\nnotAfter=Jul 1 00:00:00 2027 GMT",
        "-serial": "serial=0123456789ABCDEF",
        "-pubkey": (
            "-----BEGIN PUBLIC KEY-----\n"
            "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA3g7VAysp8Q+8SY/A4vrn\n"
            "fkF6wvmmWHTV1Gg1sPPg8ig8HdmDX0RI02EHfFWG1pRKn35hjR+uONvxfe0t1MKP\n"
            "WOd5I8PkpsrPgWRSlOQmq9pDkAZMiO7j56O5DK2iIlHj551b9Dn4lQY4RDftXqOx\n"
            "dNheqJua7CusLsUcMoE9IrytIbH6sQaHfl62R71dLiRN6sR/sGuvW/GnbGZO8D9p\n"
            "rlBj/Xw+mEDye9jgY6RqoOTZK+bClHiCswF2mg/HTIOt8ZRYU8EvrQDXaF9Oahaz\n"
            "IqTS68JqeMLLkrkNhBZEEpE+Ig1AqcSBIMXvv0exu7A8uu5/9kM6aPWBJxfGWLBh\n"
            "sQIDAQAB\n"
            "-----END PUBLIC KEY-----"
        ),
        "-text": (
            "    Signature Algorithm: sha256WithRSAEncryption\n"
            "            X509v3 Authority Key Identifier:\n"
            "                DE:1B:1E:ED:79:15:D4:3E:37:24:C3:21:BB:EC:34:39:6D:42:B2:30\n"
            "                Public-Key: (2048 bit)"
        ),
    }
    return outputs[flag]


class TestFetchCertificatePem:
    """Subprocess failure paths — the two gaps the reviewer flagged."""

    def test_missing_binary_raises_local_openssl_missing(self) -> None:
        """FileNotFoundError from subprocess.run must become the same typed
        exception openssl_probe.py raises for a missing binary — not an
        unhandled traceback."""
        with (
            patch(
                "qureddy.scanners.tls.openssl_probe.executor.subprocess.run",
                side_effect=FileNotFoundError("no such file"),
            ),
            pytest.raises(LocalOpenSSLMissing),
        ):
            fetch_certificate_pem("/nonexistent/openssl", "example.invalid", 443, None)

    def test_timeout_returns_empty_string_not_traceback(self) -> None:
        """A hung connection must degrade to 'no certificate observed'
        (empty string, same as the not-found case already handled), not
        crash the whole scan with an unhandled TimeoutExpired."""
        with patch(
            "qureddy.scanners.tls.openssl_probe.executor.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd=["openssl"], timeout=30),
        ):
            result = fetch_certificate_pem("/usr/bin/openssl", "example.invalid", 443, None)
        assert result == ""

    def test_unlaunchable_binary_raises_local_openssl_broken(self) -> None:
        """#296/#374: an OSError launching openssl (a non-executable file /
        Windows WinError 193) was previously UNCAUGHT here and crashed the
        scan. It must now surface as the typed exit-3 local-dependency error."""
        with (
            patch(
                "qureddy.scanners.tls.openssl_probe.executor.subprocess.run",
                side_effect=OSError(193, "not a valid application"),
            ),
            pytest.raises(LocalOpenSSLBroken),
        ):
            fetch_certificate_pem("/usr/bin/openssl", "example.invalid", 443, None)

    def test_group_fetch_preserves_postgres_sni_and_timeout(self) -> None:
        with patch("qureddy.scanners.tls.openssl_probe.executor.subprocess.run") as run:
            run.return_value.stdout = FIXTURE_PEM
            run.return_value.returncode = 0
            fetch_certificate_pem(
                "openssl",
                "127.0.0.1",
                5432,
                "localhost",
                timeout_seconds=3,
                starttls=StartTLSMode.POSTGRES,
                group="MLKEM1024",
            )
        run.assert_called_once()
        assert run.call_args.kwargs["timeout"] == 3
        assert run.call_args.args[0] == [
            "openssl",
            "s_client",
            "-connect",
            "127.0.0.1:5432",
            "-showcerts",
            "-groups",
            "MLKEM1024",
            "-starttls",
            "postgres",
            "-servername",
            "localhost",
        ]

    def test_fetch_preserves_the_complete_peer_certificate_chain(self) -> None:
        chain = f"noise\n{FIXTURE_PEM}\nverification\n{FIXTURE_PEM}\n"
        certificate = FIXTURE_PEM.strip()
        with patch("qureddy.scanners.tls.openssl_probe.executor.subprocess.run") as mock_run:
            mock_run.return_value.stdout = chain
            mock_run.return_value.returncode = 0
            observed = fetch_certificate_pem("/usr/bin/openssl", "example.invalid", 443, None)

        assert observed == f"{certificate}\n{certificate}"
        assert observed.count("-----BEGIN CERTIFICATE-----") == 2


class TestParseCertificate:
    """Parsing logic against a real, offline, deterministic fixture."""

    def test_self_signed_detected(self) -> None:
        with (
            patch("qureddy.scanners.tls.cert_probe._x509", side_effect=_x509_fixture),
            patch("qureddy.scanners.tls.cert_probe._is_self_signed", return_value=True),
        ):
            info = parse_certificate("/fixture/openssl", FIXTURE_PEM)
        assert info.is_self_signed is True
        assert "test.example.invalid" in info.subject
        assert info.subject == info.issuer

    def test_fields_are_populated_not_unknown_placeholders(self) -> None:
        with (
            patch("qureddy.scanners.tls.cert_probe._x509", side_effect=_x509_fixture),
            patch("qureddy.scanners.tls.cert_probe._is_self_signed", return_value=True),
        ):
            info = parse_certificate("/fixture/openssl", FIXTURE_PEM)
        assert info.serial
        assert info.signature_algorithm != "UNKNOWN"
        assert info.public_key_summary != "UNKNOWN"
        assert info.authority_key_identifier == (
            "DE:1B:1E:ED:79:15:D4:3E:37:24:C3:21:BB:EC:34:39:6D:42:B2:30"
        )

    def test_empty_pem_raises_instead_of_silently_claiming_self_signed(self) -> None:
        """Reviewer-flagged bug: subject='' == issuer='' on a failed fetch
        made every failed fetch look like a self-signed cert. Must fail
        loud, not compute a silently-wrong answer (trap #11 shape)."""
        with pytest.raises(CertificateParseError, match="empty"):
            parse_certificate("/fixture/openssl", "")

    def test_public_key_fields_ignore_dn_injected_values(self) -> None:
        """#344 item 3: the public-key algorithm/bits regexes are line-anchored,
        so an attacker-controlled DN value that embeds `Public Key Algorithm:`
        / `Public-Key:` (printed on the Subject line, before the real Subject
        Public Key Info block) cannot be mistaken for the genuine field. An
        unanchored `.search` would return the injected value first."""
        injected_text = (
            "        Subject: CN = Public Key Algorithm: ML-DSA-87, O = Public-Key: (9999 bit)\n"
            "        Subject Public Key Info:\n"
            "            Public Key Algorithm: rsaEncryption\n"
            "                Public-Key: (2048 bit)\n"
            "    Signature Algorithm: sha256WithRSAEncryption\n"
        )
        with patch(
            "qureddy.scanners.tls.cert_probe._x509",
            return_value=injected_text,
        ):
            _sig, summary, _is_pq, pubkey_algorithm, pubkey_bits, _issuer_key_id = (
                _certificate_text_details("/fixture/openssl", FIXTURE_PEM, timeout_seconds=5)
            )
        assert pubkey_algorithm == "rsaEncryption"
        assert pubkey_bits == 2048
        assert summary == "Public-Key: (2048 bit)"

    def test_public_key_fingerprint_rejects_missing_or_invalid_der(self) -> None:
        with patch(
            "qureddy.scanners.tls.cert_probe._x509",
            return_value="-----BEGIN PUBLIC KEY-----\n%%%\n-----END PUBLIC KEY-----",
        ):
            assert _public_key_sha256("/fixture/openssl", FIXTURE_PEM, 5) is None

        with patch(
            "qureddy.scanners.tls.cert_probe._x509",
            return_value="-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----",
        ):
            assert _public_key_sha256("/fixture/openssl", FIXTURE_PEM, 5) is None


class TestBuildConnectTarget:
    """IPv6 bracketing (trap #13) and empty-SNI (trap #17) — both named
    explicitly in this project's own review-skill trap list, neither
    applied to this module until this test."""

    def test_ipv4_host_unbracketed(self) -> None:
        assert build_connect_target("192.0.2.1", 443) == "192.0.2.1:443"

    def test_hostname_unbracketed(self) -> None:
        assert build_connect_target("example.invalid", 443) == "example.invalid:443"

    def test_ipv6_host_bracketed(self) -> None:
        assert build_connect_target("::1", 443) == "[::1]:443"
        assert build_connect_target("2001:db8::1", 443) == "[2001:db8::1]:443"


class TestEmptySniGuard:
    def test_empty_sni_not_passed_as_servername(self) -> None:
        """`-servername \"\"` is rejected by many servers (trap #17) — an
        empty or whitespace SNI must be treated the same as sni=None."""
        with patch("qureddy.scanners.tls.openssl_probe.executor.subprocess.run") as mock_run:
            mock_run.return_value.stdout = ""
            mock_run.return_value.returncode = 0
            fetch_certificate_pem("/usr/bin/openssl", "example.invalid", 443, "   ")
        args = mock_run.call_args[0][0]
        assert "-servername" not in args
