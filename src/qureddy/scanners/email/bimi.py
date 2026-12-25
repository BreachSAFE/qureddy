# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""BIMI (Brand Indicators for Message Identification) support.

BIMI allows domain owners to publish brand logos that email clients can display
for authenticated messages. This module fetches and validates BIMI records.

RFC References:
- RFC 9499: The BIMI Protocol
- draft-brand-indicators-for-message-identification (IETF draft)

BIMI Assertion Record format: v=BIMI1; l=<logo-url>; a=<authority-url>
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Literal

import dns.resolver

if TYPE_CHECKING:
    from collections.abc import Sequence

type BIMIStatus = Literal["valid", "invalid", "none", "error"]


@dataclass
class BIMIRecord:
    """Parsed BIMI DNS record."""

    raw: str
    version: str
    logo_url: str | None = None
    authority_url: str | None = None
    selector: str = "default"
    errors: list[str] = field(default_factory=list)

    @property
    def is_valid(self) -> bool:
        """Check if the BIMI record is valid and has a logo."""
        return bool(self.logo_url) and not self.errors

    @property
    def has_vmc(self) -> bool:
        """Check if the record includes a Verified Mark Certificate (VMC)."""
        return bool(self.authority_url)

    def as_dict(self) -> dict:
        """Return record as dictionary."""
        return {
            "raw": self.raw,
            "version": self.version,
            "logo_url": self.logo_url,
            "authority_url": self.authority_url,
            "selector": self.selector,
            "is_valid": self.is_valid,
            "has_vmc": self.has_vmc,
            "errors": self.errors,
        }


@dataclass
class BIMIResult:
    """Result of BIMI lookup and validation."""

    domain: str
    status: BIMIStatus
    record: BIMIRecord | None = None
    logo_accessible: bool | None = None
    logo_format: str | None = None
    vmc_valid: bool | None = None
    errors: list[str] = field(default_factory=list)

    @property
    def is_valid(self) -> bool:
        """Return True if BIMI is fully valid."""
        return self.status == "valid" and bool(self.record and self.record.is_valid)

    def as_dict(self) -> dict:
        """Return result as dictionary."""
        return {
            "domain": self.domain,
            "status": self.status,
            "is_valid": self.is_valid,
            "record": self.record.as_dict() if self.record else None,
            "logo_accessible": self.logo_accessible,
            "logo_format": self.logo_format,
            "vmc_valid": self.vmc_valid,
            "errors": self.errors,
        }


class BIMIScanner:
    """Scanner for BIMI DNS records and logo validation."""

    # BIMI logo must be SVG Tiny PS format
    VALID_LOGO_FORMATS = frozenset({"image/svg+xml"})

    # BIMI selectors to try
    DEFAULT_SELECTORS = ("default",)

    def __init__(
        self,
        nameserver: str | None = None,
        timeout: float = 10.0,
        validate_logo: bool = False,
    ) -> None:
        """Initialize BIMI scanner.

        Args:
            nameserver: Optional custom DNS nameserver.
            timeout: DNS lookup timeout in seconds.
            validate_logo: If True, fetch and validate the logo URL.
        """
        self.resolver = dns.resolver.Resolver()
        self.resolver.lifetime = timeout
        if nameserver:
            self.resolver.nameservers = [nameserver]
        self._validate_logo = validate_logo

    def scan(
        self,
        domain: str,
        selectors: Sequence[str] | None = None,
    ) -> BIMIResult:
        """Scan domain for BIMI record.

        Args:
            domain: Domain to scan for BIMI.
            selectors: BIMI selectors to try. Defaults to ["default"].

        Returns:
            BIMIResult with BIMI record and validation status.
        """
        if selectors is None:
            selectors = self.DEFAULT_SELECTORS

        result = BIMIResult(domain=domain, status="none")

        for selector in selectors:
            record = self._fetch_bimi(domain, selector)
            if record:
                result.record = record
                result.record.selector = selector

                if record.is_valid:
                    result.status = "valid"
                    if self._validate_logo and record.logo_url:
                        self._check_logo(record.logo_url, result)
                else:
                    result.status = "invalid"
                    result.errors.extend(record.errors)

                # Found a record, stop searching
                break

        return result

    def _fetch_bimi(self, domain: str, selector: str) -> BIMIRecord | None:
        """Fetch BIMI record from DNS."""
        bimi_domain = f"{selector}._bimi.{domain}"

        try:
            answers = self.resolver.resolve(bimi_domain, "TXT")
            for rdata in answers:
                txt = "".join(
                    s.decode() if isinstance(s, bytes) else s for s in rdata.strings
                )
                if txt.lower().startswith("v=bimi1"):
                    return self._parse_bimi(txt, selector)
        except (
            dns.resolver.NXDOMAIN,
            dns.resolver.NoAnswer,
            dns.resolver.NoNameservers,
        ):
            pass
        except dns.exception.Timeout:
            pass

        return None

    def _parse_bimi(self, raw: str, selector: str) -> BIMIRecord:
        """Parse BIMI record from TXT value."""
        record = BIMIRecord(raw=raw, version="BIMI1", selector=selector)

        # Parse tag=value pairs
        parts = raw.split(";")
        for part in parts:
            part = part.strip()
            if "=" not in part:
                continue

            tag, value = part.split("=", 1)
            tag = tag.strip().lower()
            value = value.strip()

            if tag == "v":
                if value.upper() != "BIMI1":
                    record.errors.append(f"invalid BIMI version: {value}")
            elif tag == "l":
                # Logo URL
                if self._validate_url(value):
                    record.logo_url = value
                else:
                    record.errors.append(f"invalid logo URL: {value}")
            elif tag == "a":
                # Authority (VMC) URL
                if self._validate_url(value):
                    record.authority_url = value
                else:
                    record.errors.append(f"invalid authority URL: {value}")

        # Logo URL is required
        if not record.logo_url:
            record.errors.append("BIMI record missing required logo URL (l=)")

        return record

    def _validate_url(self, url: str) -> bool:
        """Validate that URL is HTTPS and well-formed."""
        # BIMI requires HTTPS URLs
        if not url.lower().startswith("https://"):
            return False

        # Basic URL pattern check
        url_pattern = re.compile(
            r"^https://[a-zA-Z0-9][-a-zA-Z0-9]*(\.[a-zA-Z0-9][-a-zA-Z0-9]*)+(/.*)?$"
        )
        return bool(url_pattern.match(url))

    def _check_logo(self, url: str, result: BIMIResult) -> None:
        """Fetch logo and validate format."""
        try:
            import httpx

            with httpx.Client(timeout=10.0, follow_redirects=True) as client:
                response = client.head(url)

                if response.status_code == 200:
                    result.logo_accessible = True
                    content_type = response.headers.get("content-type", "")
                    # Extract MIME type without parameters
                    mime_type = content_type.split(";")[0].strip().lower()
                    result.logo_format = mime_type

                    if mime_type not in self.VALID_LOGO_FORMATS:
                        result.errors.append(
                            f"invalid logo format: {mime_type} (expected SVG)"
                        )
                else:
                    result.logo_accessible = False
                    result.errors.append(
                        f"logo URL returned status {response.status_code}"
                    )
        except Exception as exc:
            result.logo_accessible = False
            result.errors.append(f"failed to fetch logo: {exc}")


def fetch_bimi(
    domain: str,
    nameserver: str | None = None,
    timeout: float = 10.0,
    validate_logo: bool = False,
) -> BIMIResult:
    """Convenience function to fetch BIMI record for a domain.

    Args:
        domain: Domain to scan for BIMI.
        nameserver: Optional custom DNS nameserver.
        timeout: DNS lookup timeout in seconds.
        validate_logo: If True, fetch and validate the logo URL.

    Returns:
        BIMIResult with BIMI record and validation status.
    """
    scanner = BIMIScanner(
        nameserver=nameserver,
        timeout=timeout,
        validate_logo=validate_logo,
    )
    return scanner.scan(domain)


def has_bimi(domain: str, nameserver: str | None = None) -> bool:
    """Quick check if domain has a BIMI record.

    Args:
        domain: Domain to check for BIMI.
        nameserver: Optional custom DNS nameserver.

    Returns:
        True if domain has a valid BIMI record.
    """
    result = fetch_bimi(domain, nameserver=nameserver, validate_logo=False)
    return result.is_valid
