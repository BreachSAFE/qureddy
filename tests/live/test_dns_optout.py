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
from qureddy.scanners.common.dns_verify import dnssec_imports

if TYPE_CHECKING:
    from qureddy.core.dns import DNSRecord

with dnssec_imports():
    import dns.dnssec

_PARENT = dns.name.from_text("example.")
_CHILD = "mail.example"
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


def _denial(case: str) -> tuple[dns.rrset.RRset, ...]:
    """The two-owner ring wraps from ns.example to the apex across mail.example."""
    apex = dns.dnssec.nsec3_hash(_PARENT, None, 0, 1)
    ns = dns.dnssec.nsec3_hash("ns.example.", None, 0, 1)
    child = dns.dnssec.nsec3_hash(f"{_CHILD}.", None, 0, 1)
    assert apex < ns < child
    soa = dns.rrset.from_text(
        _PARENT, 60, "IN", "SOA", "ns.example. hostmaster.example. 1 60 30 600 60"
    )
    closest = dns.rrset.from_text(
        f"{apex}.example.", 60, "IN", "NSEC3", f"1 0 0 - {ns} NS SOA RRSIG DNSKEY NSEC3PARAM"
    )
    flag = 0 if case == "no-optout" else 1
    # The next owner is explicitly outside the denial interval (RFC 5155 §3.1.7).
    end = child if case == "next-owner" else apex
    span = dns.rrset.from_text(f"{ns}.example.", 60, "IN", "NSEC3", f"1 {flag} 0 - {end} A RRSIG")
    if case == "missing-closest":
        return soa, span
    return soa, closest, span


def _signed_parent(case: str) -> tuple[dns.rrset.RRset, list[dns.rrset.RRset]]:
    """Sign online using fresh parent material and optionally withhold its authentic key."""
    private = ec.generate_private_key(ec.SECP256R1())
    key = dns.dnssec.make_dnskey(private.public_key(), "ECDSAP256SHA256", flags=257)
    authority: list[dns.rrset.RRset] = []
    rows = _denial(case)
    for records in rows:
        signing = private
        if case == "wrong-span-signature" and records is rows[-1]:
            signing = ec.generate_private_key(ec.SECP256R1())
        signature = dns.dnssec.sign(records, signing, _PARENT, key, lifetime=600)
        authority.extend((records, dns.rrset.from_rdata(records.name, 60, signature)))
    if case == "wrong-key":
        other = ec.generate_private_key(ec.SECP256R1())
        key = dns.dnssec.make_dnskey(other.public_key(), "ECDSAP256SHA256", flags=257)
    return dns.rrset.from_rdata(_PARENT, 60, key), authority


async def _lookup(folder: Path, case: str) -> tuple[DNSRecord, DNSRecord, DNSRecord, list[str]]:
    """Serve one DNS frame per connection and count the actual wire exchanges."""
    dnskey, authority = _signed_parent(case)
    questions: list[str] = []

    async def respond(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            async with asyncio.timeout(3):
                size = int.from_bytes(await reader.readexactly(2))
                request = dns.message.from_wire(await reader.readexactly(size))
                (question,) = request.question
                questions.append(question.to_text())
                response = dns.message.make_response(request, recursion_available=True)
                if question.rdtype == dns.rdatatype.DS:
                    response.authority.extend(authority)
                elif question.rdtype == dns.rdatatype.DNSKEY:
                    response.answer.append(dnskey)
                    if case != "untrusted-key":
                        response.flags |= dns.flags.AD
                else:
                    answer = dns.rrset.from_text(question.name, 60, "IN", "TXT", '"v=spf1 -all"')
                    response.answer.append(answer)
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
        first = await asyncio.to_thread(resolve_record, _CHILD, "TXT", resolver)
        again = await asyncio.to_thread(resolve_record, _CHILD, "TXT", resolver)
        policy_questions = questions.copy()
        resolver.inventory_owner = _CHILD
        delegation = await asyncio.to_thread(resolve_record, _CHILD, "DS", resolver)
        assert questions[len(policy_questions) :] == ["mail.example. IN DS"]
        return first, again, delegation, policy_questions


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
    record, again, delegation, questions = asyncio.run(_lookup(tmp_path, case))
    assert record.status == "answer"
    assert questions[:2] == ["mail.example. IN TXT", "mail.example. IN DS"]
    assert record.ds_queries == (_CHILD,)
    assert record.unsigned_delegation is None
    assert record.dnssec == ("insecure" if case == "valid" else "indeterminate")
    assert record.optout_span == (_CHILD if case == "valid" else None)
    assert again.dnssec == record.dnssec
    assert again.optout_span == record.optout_span
    assert again.denial_attempts == 0
    assert dns_attempts([record, again]) == len(questions)
    _check_attempts(case, record, questions)
    _check_report(record, case == "valid")
    public = DNSObservation.model_validate_json(delegation.observation().model_dump_json())
    assert public.status == "nodata"
    if case == "valid":
        proof = public.parent_ds_proof
        assert proof is not None
        assert (proof.parent_zone, proof.ds_owner, proof.kind) == ("example", _CHILD, "optout")
        assert {signer.covers for signer in proof.signers} == {"SOA", "NSEC3"}
        assert {signer.algorithm for signer in proof.signers} == {13}
    else:
        assert public.parent_ds_proof is None
