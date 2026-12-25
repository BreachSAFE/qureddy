# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""DNS-based email security policy scanners: SPF, DMARC, MTA-STS, TLS-RPT.

RFC References:
- SPF: RFC 7208 (Sender Policy Framework)
- DMARC: RFC 7489 (Domain-based Message Authentication)
- MTA-STS: RFC 8461 (SMTP MTA Strict Transport Security)
- TLS-RPT: RFC 8460 (SMTP TLS Reporting)
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING

import dns.resolver

if TYPE_CHECKING:
    from collections.abc import Sequence


class SPFQualifier(Enum):
    """SPF mechanism qualifiers per RFC 7208 section 4.6.2."""

    PASS = "+"
    FAIL = "-"
    SOFTFAIL = "~"
    NEUTRAL = "?"


class DMARCPolicy(Enum):
    """DMARC policy values per RFC 7489 section 6.3."""

    NONE = "none"
    QUARANTINE = "quarantine"
    REJECT = "reject"


class MTASTSMode(Enum):
    """MTA-STS policy modes per RFC 8461 section 5."""

    ENFORCE = "enforce"
    TESTING = "testing"
    NONE = "none"


@dataclass
class SPFMechanism:
    """A single SPF mechanism with qualifier."""

    qualifier: SPFQualifier
    mechanism: str
    value: str | None = None


@dataclass
class SPFRecord:
    """Parsed SPF record per RFC 7208."""

    raw: str
    version: str
    mechanisms: list[SPFMechanism] = field(default_factory=list)
    all_qualifier: SPFQualifier | None = None
    includes: list[str] = field(default_factory=list)
    redirects: str | None = None
    errors: list[str] = field(default_factory=list)

    @property
    def is_permissive(self) -> bool:
        """Check if the policy is overly permissive (+all or ?all)."""
        return self.all_qualifier in (SPFQualifier.PASS, SPFQualifier.NEUTRAL)

    @property
    def policy_strength(self) -> str:
        """Human-readable policy strength assessment."""
        if self.all_qualifier == SPFQualifier.FAIL:
            return "strict (-all)"
        elif self.all_qualifier == SPFQualifier.SOFTFAIL:
            return "moderate (~all)"
        elif self.all_qualifier == SPFQualifier.PASS:
            return "permissive (+all)"
        elif self.all_qualifier == SPFQualifier.NEUTRAL:
            return "neutral (?all)"
        return "undefined"


@dataclass
class DMARCRecord:
    """Parsed DMARC record per RFC 7489."""

    raw: str
    version: str
    policy: DMARCPolicy
    subdomain_policy: DMARCPolicy | None = None
    pct: int = 100
    rua: list[str] = field(default_factory=list)
    ruf: list[str] = field(default_factory=list)
    adkim: str = "r"  # relaxed
    aspf: str = "r"  # relaxed
    fo: str = "0"
    rf: str = "afrf"
    ri: int = 86400
    errors: list[str] = field(default_factory=list)

    @property
    def is_weak(self) -> bool:
        """Check if the policy is weak (p=none)."""
        return self.policy == DMARCPolicy.NONE

    @property
    def has_reporting(self) -> bool:
        """Check if aggregate reporting is configured."""
        return len(self.rua) > 0

    @property
    def has_forensic_reporting(self) -> bool:
        """Check if forensic reporting is configured."""
        return len(self.ruf) > 0


@dataclass
class MTASTSPolicy:
    """Parsed MTA-STS policy per RFC 8461."""

    raw: str
    version: str
    mode: MTASTSMode
    mx_patterns: list[str] = field(default_factory=list)
    max_age: int = 0
    errors: list[str] = field(default_factory=list)

    @property
    def is_enforcing(self) -> bool:
        """Check if the policy is in enforce mode."""
        return self.mode == MTASTSMode.ENFORCE


@dataclass
class TLSRPTRecord:
    """Parsed TLS-RPT record per RFC 8460."""

    raw: str
    version: str
    rua: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def is_configured(self) -> bool:
        """Check if reporting is configured."""
        return len(self.rua) > 0


class DNSPolicyScanner:
    """Scanner for DNS-based email security policies."""

    def __init__(
        self,
        nameserver: str | None = None,
        timeout: float = 10.0,
    ) -> None:
        self.resolver = dns.resolver.Resolver()
        self.resolver.lifetime = timeout
        if nameserver:
            self.resolver.nameservers = [nameserver]

    def fetch_spf(self, domain: str) -> SPFRecord | None:
        """Fetch and parse SPF record for domain."""
        try:
            answers = self.resolver.resolve(domain, "TXT")
            for rdata in answers:
                txt = "".join(s.decode() if isinstance(s, bytes) else s for s in rdata.strings)
                if txt.lower().startswith("v=spf1"):
                    return self._parse_spf(txt)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
            pass
        except dns.exception.Timeout:
            pass
        return None

    def _parse_spf(self, raw: str) -> SPFRecord:
        """Parse SPF record per RFC 7208."""
        record = SPFRecord(raw=raw, version="spf1")
        parts = raw.split()

        for part in parts[1:]:  # Skip v=spf1
            qualifier = SPFQualifier.PASS  # Default qualifier
            if part[0] in "+-~?":
                qualifier = SPFQualifier(part[0])
                part = part[1:]

            if part.lower() == "all":
                record.all_qualifier = qualifier
            elif part.lower().startswith("include:"):
                record.includes.append(part[8:])
                record.mechanisms.append(SPFMechanism(qualifier, "include", part[8:]))
            elif part.lower().startswith("redirect="):
                record.redirects = part[9:]
            elif part.lower().startswith("a:"):
                record.mechanisms.append(SPFMechanism(qualifier, "a", part[2:]))
            elif part.lower() == "a":
                record.mechanisms.append(SPFMechanism(qualifier, "a", None))
            elif part.lower().startswith("mx:"):
                record.mechanisms.append(SPFMechanism(qualifier, "mx", part[3:]))
            elif part.lower() == "mx":
                record.mechanisms.append(SPFMechanism(qualifier, "mx", None))
            elif part.lower().startswith("ip4:"):
                record.mechanisms.append(SPFMechanism(qualifier, "ip4", part[4:]))
            elif part.lower().startswith("ip6:"):
                record.mechanisms.append(SPFMechanism(qualifier, "ip6", part[4:]))
            elif part.lower().startswith("ptr:"):
                record.mechanisms.append(SPFMechanism(qualifier, "ptr", part[4:]))
                record.errors.append("ptr mechanism is deprecated per RFC 7208")
            elif part.lower() == "ptr":
                record.mechanisms.append(SPFMechanism(qualifier, "ptr", None))
                record.errors.append("ptr mechanism is deprecated per RFC 7208")
            elif part.lower().startswith("exists:"):
                record.mechanisms.append(SPFMechanism(qualifier, "exists", part[7:]))

        return record

    def fetch_dmarc(self, domain: str) -> DMARCRecord | None:
        """Fetch and parse DMARC record for domain."""
        dmarc_domain = f"_dmarc.{domain}"
        try:
            answers = self.resolver.resolve(dmarc_domain, "TXT")
            for rdata in answers:
                txt = "".join(s.decode() if isinstance(s, bytes) else s for s in rdata.strings)
                if txt.lower().startswith("v=dmarc1"):
                    return self._parse_dmarc(txt)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
            pass
        except dns.exception.Timeout:
            pass
        return None

    def _parse_dmarc(self, raw: str) -> DMARCRecord:
        """Parse DMARC record per RFC 7489."""
        record = DMARCRecord(raw=raw, version="DMARC1", policy=DMARCPolicy.NONE)

        # Parse tag=value pairs
        parts = raw.split(";")
        for part in parts:
            part = part.strip()
            if "=" not in part:
                continue
            tag, value = part.split("=", 1)
            tag = tag.strip().lower()
            value = value.strip()

            if tag == "p":
                try:
                    record.policy = DMARCPolicy(value.lower())
                except ValueError:
                    record.errors.append(f"invalid policy value: {value}")
            elif tag == "sp":
                try:
                    record.subdomain_policy = DMARCPolicy(value.lower())
                except ValueError:
                    record.errors.append(f"invalid subdomain policy value: {value}")
            elif tag == "pct":
                try:
                    record.pct = int(value)
                except ValueError:
                    record.errors.append(f"invalid pct value: {value}")
            elif tag == "rua":
                record.rua = [uri.strip() for uri in value.split(",")]
            elif tag == "ruf":
                record.ruf = [uri.strip() for uri in value.split(",")]
            elif tag == "adkim":
                record.adkim = value.lower()
            elif tag == "aspf":
                record.aspf = value.lower()
            elif tag == "fo":
                record.fo = value
            elif tag == "rf":
                record.rf = value.lower()
            elif tag == "ri":
                try:
                    record.ri = int(value)
                except ValueError:
                    record.errors.append(f"invalid ri value: {value}")

        return record

    def fetch_mta_sts_dns(self, domain: str) -> str | None:
        """Fetch MTA-STS DNS record for domain."""
        sts_domain = f"_mta-sts.{domain}"
        try:
            answers = self.resolver.resolve(sts_domain, "TXT")
            for rdata in answers:
                txt = "".join(s.decode() if isinstance(s, bytes) else s for s in rdata.strings)
                if txt.lower().startswith("v=sts"):
                    return txt
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
            pass
        except dns.exception.Timeout:
            pass
        return None

    def fetch_mta_sts_policy(self, domain: str) -> MTASTSPolicy | None:
        """Fetch and parse MTA-STS policy via HTTPS."""
        import httpx

        url = f"https://mta-sts.{domain}/.well-known/mta-sts.txt"
        try:
            with httpx.Client(timeout=10.0, follow_redirects=True) as client:
                response = client.get(url)
                if response.status_code == 200:
                    return self._parse_mta_sts(response.text)
        except httpx.HTTPError:
            pass
        return None

    def _parse_mta_sts(self, raw: str) -> MTASTSPolicy:
        """Parse MTA-STS policy per RFC 8461."""
        policy = MTASTSPolicy(raw=raw, version="STSv1", mode=MTASTSMode.NONE)

        for line in raw.strip().split("\n"):
            line = line.strip()
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            key = key.strip().lower()
            value = value.strip()

            if key == "version":
                policy.version = value
            elif key == "mode":
                try:
                    policy.mode = MTASTSMode(value.lower())
                except ValueError:
                    policy.errors.append(f"invalid mode value: {value}")
            elif key == "mx":
                policy.mx_patterns.append(value)
            elif key == "max_age":
                try:
                    policy.max_age = int(value)
                except ValueError:
                    policy.errors.append(f"invalid max_age value: {value}")

        return policy

    def fetch_tlsrpt(self, domain: str) -> TLSRPTRecord | None:
        """Fetch and parse TLS-RPT record for domain."""
        tlsrpt_domain = f"_smtp._tls.{domain}"
        try:
            answers = self.resolver.resolve(tlsrpt_domain, "TXT")
            for rdata in answers:
                txt = "".join(s.decode() if isinstance(s, bytes) else s for s in rdata.strings)
                if txt.lower().startswith("v=tlsrptv1"):
                    return self._parse_tlsrpt(txt)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
            pass
        except dns.exception.Timeout:
            pass
        return None

    def _parse_tlsrpt(self, raw: str) -> TLSRPTRecord:
        """Parse TLS-RPT record per RFC 8460."""
        record = TLSRPTRecord(raw=raw, version="TLSRPTv1")

        parts = raw.split(";")
        for part in parts:
            part = part.strip()
            if "=" not in part:
                continue
            tag, value = part.split("=", 1)
            tag = tag.strip().lower()
            value = value.strip()

            if tag == "rua":
                record.rua = [uri.strip() for uri in value.split(",")]

        return record

    def scan_domain(
        self, domain: str
    ) -> tuple[SPFRecord | None, DMARCRecord | None, MTASTSPolicy | None, TLSRPTRecord | None]:
        """Scan all DNS-based email security policies for a domain."""
        spf = self.fetch_spf(domain)
        dmarc = self.fetch_dmarc(domain)

        # MTA-STS requires both DNS record and HTTPS policy
        mta_sts_dns = self.fetch_mta_sts_dns(domain)
        mta_sts = self.fetch_mta_sts_policy(domain) if mta_sts_dns else None

        tlsrpt = self.fetch_tlsrpt(domain)

        return spf, dmarc, mta_sts, tlsrpt


def bruteforce_dkim_selectors(
    domain: str,
    selectors: Sequence[str] | None = None,
    nameserver: str | None = None,
    timeout: float = 5.0,
) -> list[tuple[str, str]]:
    """Bruteforce common DKIM selectors for a domain.

    Returns list of (selector, public_key_record) tuples.
    """
    if selectors is None:
        selectors = [
            "default",
            "google",
            "selector1",
            "selector2",
            "k1",
            "k2",
            "dkim",
            "mail",
            "s1",
            "s2",
            "email",
            "smtp",
            "mta",
            "postfix",
            "mx",
        ]

    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    if nameserver:
        resolver.nameservers = [nameserver]

    found = []
    for selector in selectors:
        dkim_domain = f"{selector}._domainkey.{domain}"
        try:
            answers = resolver.resolve(dkim_domain, "TXT")
            for rdata in answers:
                txt = "".join(s.decode() if isinstance(s, bytes) else s for s in rdata.strings)
                if "v=dkim1" in txt.lower() or "p=" in txt:
                    found.append((selector, txt))
                    break
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
            pass
        except dns.exception.Timeout:
            pass

    return found
