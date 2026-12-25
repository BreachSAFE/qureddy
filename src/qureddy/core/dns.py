# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Shared DNS lookup primitives for all scanners.

Low-level DNS queries using dnspython. Returns typed results or None on failure.
Callers decide how to handle missing records (finding vs fatal error).

Usage:
    from qureddy.core.dns import query_txt, query_mx, query_tlsa

    # Email scanner
    dmarc = query_txt(f"_dmarc.{domain}")
    mx_records = query_mx(domain)

    # TLS scanner (future DANE support)
    tlsa = query_tlsa(f"_443._tcp.{hostname}")
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

import dns.exception
import dns.rdatatype
import dns.resolver

if TYPE_CHECKING:
    from collections.abc import Sequence

# Default timeout for DNS queries (seconds)
DEFAULT_TIMEOUT: float = 5.0


@dataclass(frozen=True, slots=True)
class MXRecord:
    """A single MX record with preference and exchange hostname."""

    preference: int
    exchange: str


@dataclass(frozen=True, slots=True)
class TLSARecord:
    """A DANE TLSA record (RFC 6698).

    usage: 0=CA, 1=service cert, 2=trust anchor, 3=domain-issued
    selector: 0=full cert, 1=SubjectPublicKeyInfo
    matching_type: 0=exact, 1=SHA-256, 2=SHA-512
    certificate_data: hex-encoded hash or certificate
    """

    usage: int
    selector: int
    matching_type: int
    certificate_data: str


def query_txt(name: str, *, timeout: float = DEFAULT_TIMEOUT) -> str | None:
    """Query a single TXT record, concatenating strings per RFC 7208 §3.3.

    Returns None if the record doesn't exist or query fails.
    For SPF/DKIM/DMARC, callers typically expect exactly one TXT record.
    """
    try:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = timeout
        answers = resolver.resolve(name, dns.rdatatype.TXT)
        # Concatenate all strings in the first TXT record
        for rdata in answers:
            return b"".join(rdata.strings).decode("utf-8", errors="replace")
    except (dns.exception.DNSException, OSError):
        pass
    return None


def query_txt_all(name: str, *, timeout: float = DEFAULT_TIMEOUT) -> Sequence[str]:
    """Query all TXT records at a name.

    Returns empty sequence if no records exist or query fails.
    Useful when multiple TXT records may exist (e.g., SPF + other records).
    """
    try:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = timeout
        answers = resolver.resolve(name, dns.rdatatype.TXT)
        return tuple(
            b"".join(rdata.strings).decode("utf-8", errors="replace") for rdata in answers
        )
    except (dns.exception.DNSException, OSError):
        pass
    return ()


def query_mx(domain: str, *, timeout: float = DEFAULT_TIMEOUT) -> Sequence[MXRecord]:
    """Query MX records for a domain, sorted by preference (lowest first).

    Returns empty sequence if no MX records exist or query fails.
    """
    try:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = timeout
        answers = resolver.resolve(domain, dns.rdatatype.MX)
        records = [
            MXRecord(preference=rdata.preference, exchange=str(rdata.exchange).rstrip("."))
            for rdata in answers
        ]
        return tuple(sorted(records, key=lambda r: r.preference))
    except (dns.exception.DNSException, OSError):
        pass
    return ()


def query_tlsa(name: str, *, timeout: float = DEFAULT_TIMEOUT) -> Sequence[TLSARecord]:
    """Query TLSA records for DANE (RFC 6698).

    Name format: _port._proto.hostname (e.g., _25._tcp.mail.example.com)
    Returns empty sequence if no TLSA records exist or query fails.
    """
    try:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = timeout
        answers = resolver.resolve(name, dns.rdatatype.TLSA)
        return tuple(
            TLSARecord(
                usage=rdata.usage,
                selector=rdata.selector,
                matching_type=rdata.mtype,
                certificate_data=rdata.cert.hex(),
            )
            for rdata in answers
        )
    except (dns.exception.DNSException, OSError):
        pass
    return ()


def query_caa(domain: str, *, timeout: float = DEFAULT_TIMEOUT) -> Sequence[tuple[int, str, str]]:
    """Query CAA records for a domain (RFC 8659).

    Returns sequence of (flags, tag, value) tuples.
    Empty sequence if no CAA records exist or query fails.
    """
    try:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = timeout
        answers = resolver.resolve(domain, dns.rdatatype.CAA)
        return tuple((rdata.flags, rdata.tag.decode("ascii"), rdata.value) for rdata in answers)
    except (dns.exception.DNSException, OSError):
        pass
    return ()


def query_sshfp(hostname: str, *, timeout: float = DEFAULT_TIMEOUT) -> Sequence[tuple[int, int, str]]:
    """Query SSHFP records for a hostname (RFC 4255).

    Returns sequence of (algorithm, fp_type, fingerprint) tuples.
    algorithm: 1=RSA, 2=DSA, 3=ECDSA, 4=Ed25519, 6=Ed448
    fp_type: 1=SHA-1, 2=SHA-256
    Empty sequence if no SSHFP records exist or query fails.
    """
    try:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = timeout
        answers = resolver.resolve(hostname, dns.rdatatype.SSHFP)
        return tuple(
            (rdata.algorithm, rdata.fp_type, rdata.fingerprint.hex()) for rdata in answers
        )
    except (dns.exception.DNSException, OSError):
        pass
    return ()
