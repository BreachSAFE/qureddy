# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Live DoT resolver → signed NSEC3 denial → independent Opt-Out status (#1859).

An ephemeral parent signs the closest encloser and its next-closer span.
Only the parent's DNSKEY answer can carry AD in these exchanges (RFC 5155 §9.2).
"""

from __future__ import annotations

import asyncio
import ssl
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING

import dns.flags
import dns.message
import dns.name
import dns.rdatatype
import dns.rrset
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from qureddy.core.dns import DNSObservation
from qureddy.scanners.common.dns_evidence import dns_attempts, dns_collection_coverage
from qureddy.scanners.common.dns_query import resolve_record
from qureddy.scanners.common.dns_resolver import LoopbackResolver
from tests._dns_optout import CHILD, signed_responder

if TYPE_CHECKING:
    from qureddy.core.dns import DNSRecord

_VALIDATOR = "resolver.example"
_PEM = serialization.Encoding.PEM


def _certificate(
    name: str, subject: ec.EllipticCurvePrivateKey, issuer: ec.EllipticCurvePrivateKey
) -> x509.Certificate:
    """Create a short-lived CA or a leaf bound to the resolver's DNS name."""
    now = datetime.now(UTC)
    ca = subject is issuer
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)]))
        .issuer_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Test CA")]))
        .public_key(subject.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(minutes=10))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(subject.public_key()), False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.public_key()), False
        )
    )
    if ca:
        usage = x509.KeyUsage(False, False, False, False, False, True, True, False, False)
        builder = builder.add_extension(usage, critical=True)
    else:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False)
    return builder.sign(issuer, hashes.SHA256())


def _dot_context(folder: Path) -> ssl.SSLContext:
    """The client verifies the temporary CA, SAN and signed TLS session normally."""
    issuer = ec.generate_private_key(ec.SECP256R1())
    leaf = ec.generate_private_key(ec.SECP256R1())
    ca = _certificate("Test CA", issuer, issuer)
    (folder / "ca.pem").write_bytes(ca.public_bytes(_PEM))
    server = _certificate(_VALIDATOR, leaf, issuer)
    private = leaf.private_bytes(
        _PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    chain = folder / "resolver.pem"
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.set_alpn_protocols(["dot"])
    try:
        chain.write_bytes(server.public_bytes(_PEM) + private)
        context.load_cert_chain(chain)
    finally:
        chain.unlink(missing_ok=True)
    return context


async def _lookup(folder: Path, case: str) -> tuple[DNSRecord, DNSRecord, list[str]]:
    """Serve one DNS frame per connection and count the actual wire exchanges."""
    questions: list[str] = []
    reply = signed_responder(case, questions)

    async def respond(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            async with asyncio.timeout(3):
                size = int.from_bytes(await reader.readexactly(2))
                request = dns.message.from_wire(await reader.readexactly(size))
                response = reply(request)
                writer.write(response.to_wire(prepend_length=True))
                await writer.drain()
        finally:
            writer.close()
            # dnspython may close the socket immediately after reading the response.
            with suppress(ConnectionResetError):
                await writer.wait_closed()

    async with await asyncio.start_server(
        respond, "127.0.0.1", 0, ssl=_dot_context(folder)
    ) as dns_server:
        port = dns_server.sockets[0].getsockname()[1]
        resolver = LoopbackResolver(None, {"port": port, "validator_name": _VALIDATOR})
        first = await asyncio.to_thread(resolve_record, CHILD, "TXT", resolver)
        again = await asyncio.to_thread(resolve_record, CHILD, "TXT", resolver)
        return first, again, questions


def _check_attempts(case: str, record: DNSRecord, questions: list[str]) -> None:
    """Only a complete candidate denial justifies a parent DNSKEY request."""
    assert questions[-1] == "mail.example. IN TXT"
    if case in {"valid", "wrong-key", "untrusted-key", "wrong-span-signature"}:
        assert questions[2:-1] == ["example. IN DNSKEY"]
        assert record.dnskey_queries == ("example",)
    else:
        assert not questions[2:-1]
        assert not record.dnskey_queries


def _check_report(record: DNSRecord, valid: bool) -> None:
    """The public evidence carries the proof type, never the parent key material."""
    public = DNSObservation.model_validate_json(record.observation().model_dump_json())
    assert public.optout_span == record.optout_span
    assert public.dnskey_queries == record.dnskey_queries
    receipts = dns_collection_coverage([public], collector="DNS", scope="mail")
    (validator,) = (r for r in receipts if r.scope == "Validating resolver")
    assert validator.state.value == ("complete" if valid else "partial")
    assert validator.reason
    assert f"DNSKEY lookups: {len(record.dnskey_queries)}." in validator.reason


@pytest.mark.parametrize(
    "case",
    [
        "valid",
        "wrong-key",
        "untrusted-key",
        "wrong-span-signature",
        "missing-closest",
        "no-optout",
        "next-owner",
    ],
)
def test_optout_requires_signed_coverage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    """The signed span denies a secure path without proving the child exists."""
    monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "ca.pem"))
    record, again, questions = asyncio.run(_lookup(tmp_path, case))
    assert record.status == "answer"
    assert questions[:2] == ["mail.example. IN TXT", "mail.example. IN DS"]
    assert record.ds_queries == (CHILD,)
    assert record.unsigned_delegation is None
    assert record.dnssec == ("insecure" if case == "valid" else "indeterminate")
    assert record.optout_span == (CHILD if case == "valid" else None)
    assert again.dnssec == record.dnssec
    assert again.optout_span == record.optout_span
    assert again.denial_attempts == 0
    assert dns_attempts([record, again]) == len(questions)
    _check_attempts(case, record, questions)
    _check_report(record, case == "valid")
