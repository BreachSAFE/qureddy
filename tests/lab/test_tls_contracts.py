# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Local-only acceptance tests for the shared TLS lab contracts."""

from __future__ import annotations

import socket
import ssl
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from tests.lab.tls_contracts import (
    TLS_PROFILE_CATALOG,
    TLSMode,
    TLSProfileCatalog,
    TLSProfileExpectation,
    TLSScanRequest,
)


def _write_loopback_certificate(tmp_path: Path) -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    certificate_path = tmp_path / "loopback-cert.pem"
    key_path = tmp_path / "loopback-key.pem"
    certificate_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return certificate_path, key_path


def _serve_one_tls13_connection(
    listener: socket.socket,
    certificate_path: Path,
    key_path: Path,
    ready: threading.Event,
    errors: list[BaseException],
) -> None:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(certificate_path, key_path)
    listener.settimeout(5)
    ready.set()
    try:
        connection, _ = listener.accept()
        with connection, context.wrap_socket(connection, server_side=True) as tls:
            if tls.recv(4) != b"ping":
                raise AssertionError("loopback TLS server received an unexpected payload")
            tls.sendall(b"pong")
    except (AssertionError, OSError) as exc:  # asserted through the thread result
        errors.append(exc)


def test_profile_catalog_keeps_named_fixture_expectations_descriptive() -> None:
    assert TLS_PROFILE_CATALOG.names == ("rsa-1024", "tls1.0-1.1", "3des-cbc")
    assert all(
        profile.expectation_kind == "descriptive" for profile in TLS_PROFILE_CATALOG.profiles
    )
    assert "RSA-1024" in TLS_PROFILE_CATALOG.get("rsa-1024").description
    assert "TLS 1.0" in TLS_PROFILE_CATALOG.get("tls1.0-1.1").description
    assert "3DES-CBC" in TLS_PROFILE_CATALOG.get("3des-cbc").description


def test_tls_scan_request_is_protocol_neutral_and_validated() -> None:
    request = TLSScanRequest(
        host="127.0.0.1",
        port=443,
        protocol="fixture",
        mode=TLSMode.DIRECT,
        sni="localhost",
    )

    assert request.protocol == "fixture"
    assert request.mode is TLSMode.DIRECT
    assert request.sni == "localhost"

    with pytest.raises(ValueError, match="port"):
        TLSScanRequest(host="127.0.0.1", port=0, protocol="fixture", mode=TLSMode.STARTTLS)
    with pytest.raises(ValueError, match="host"):
        TLSScanRequest(host=" ", port=443, protocol="fixture", mode=TLSMode.STARTTLS)
    with pytest.raises(ValueError, match="protocol"):
        TLSScanRequest(host="127.0.0.1", port=443, protocol=" ", mode=TLSMode.STARTTLS)
    with pytest.raises(ValueError, match="timeouts"):
        TLSScanRequest(
            host="127.0.0.1",
            port=443,
            protocol="fixture",
            mode=TLSMode.STARTTLS,
            handshake_timeout_seconds=0,
        )
    with pytest.raises(ValueError, match="unique"):
        TLSProfileCatalog(
            (
                TLSProfileExpectation(name="duplicate", description="first"),
                TLSProfileExpectation(name="duplicate", description="second"),
            )
        )


def test_strong_tls13_loopback_acceptance_uses_fresh_temporary_material(tmp_path: Path) -> None:
    certificate_path, key_path = _write_loopback_certificate(tmp_path)
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    request = TLSScanRequest(
        host="127.0.0.1",
        port=port,
        protocol="fixture",
        mode=TLSMode.DIRECT,
        connect_timeout_seconds=2,
        handshake_timeout_seconds=2,
        sni="localhost",
    )
    ready = threading.Event()
    errors: list[BaseException] = []
    server = threading.Thread(
        target=_serve_one_tls13_connection,
        args=(listener, certificate_path, key_path, ready, errors),
        daemon=True,
    )
    server.start()
    assert ready.wait(timeout=2)

    client_context = ssl.create_default_context(cafile=str(certificate_path))
    client_context.minimum_version = ssl.TLSVersion.TLSv1_3
    client_context.maximum_version = ssl.TLSVersion.TLSv1_3
    client_context.check_hostname = True
    client_context.verify_mode = ssl.CERT_REQUIRED
    with (
        socket.create_connection(
            (request.host, request.port), timeout=request.connect_timeout_seconds
        ) as raw,
    ):
        raw.settimeout(request.handshake_timeout_seconds)
        assert raw.gettimeout() == request.handshake_timeout_seconds
        with client_context.wrap_socket(raw, server_hostname=request.sni) as tls:
            assert tls.version() == "TLSv1.3"
            tls.sendall(b"ping")
            assert tls.recv(4) == b"pong"

    server.join(timeout=2)
    listener.close()
    assert errors == []
