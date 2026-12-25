# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""ARC (Authenticated Received Chain) validation per RFC 8617.

ARC provides a mechanism for preserving email authentication results across
message forwarding and mailing lists. This module validates ARC chains in
email messages.

RFC References:
- RFC 8617: The Authenticated Received Chain (ARC) Protocol
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.message import Message
from typing import TYPE_CHECKING, Literal

import dkim  # type: ignore[import-untyped]

if TYPE_CHECKING:
    from collections.abc import Callable

type ARCVerdict = Literal["pass", "fail", "none"]


@dataclass
class ARCInstance:
    """A single ARC instance (set of ARC headers at one index)."""

    index: int
    domain: str
    selector: str
    algorithm: str
    cv: ARCVerdict  # Chain validation status from ARC-Seal
    verified: bool | None = None
    error: str | None = None


@dataclass
class ARCChainResult:
    """Result of ARC chain validation."""

    verdict: ARCVerdict
    instances: list[ARCInstance] = field(default_factory=list)
    chain_length: int = 0
    errors: list[str] = field(default_factory=list)
    verified_at: datetime | None = None

    @property
    def is_valid(self) -> bool:
        """Return True if the ARC chain passes validation."""
        return self.verdict == "pass"

    def as_dict(self) -> dict:
        """Return result as dictionary."""
        return {
            "verdict": self.verdict,
            "chain_length": self.chain_length,
            "is_valid": self.is_valid,
            "instances": [
                {
                    "index": inst.index,
                    "domain": inst.domain,
                    "selector": inst.selector,
                    "algorithm": inst.algorithm,
                    "cv": inst.cv,
                    "verified": inst.verified,
                    "error": inst.error,
                }
                for inst in self.instances
            ],
            "errors": self.errors,
            "verified_at": self.verified_at.isoformat() if self.verified_at else None,
        }


class ARCValidator:
    """Validate ARC chains in email messages using dkimpy."""

    def __init__(
        self,
        dns_lookup: Callable[[bytes], bytes] | None = None,
        timeout: float = 10.0,
    ) -> None:
        """Initialize ARC validator.

        Args:
            dns_lookup: Optional custom DNS lookup function for DKIM keys.
                       If not provided, uses system DNS.
            timeout: DNS lookup timeout in seconds.
        """
        self._dns_lookup = dns_lookup
        self._timeout = timeout
        self._logger = logging.getLogger("email.arc")

    def validate(self, message: bytes | Message) -> ARCChainResult:
        """Validate ARC chain in an email message.

        Args:
            message: Raw email bytes or parsed Message object.

        Returns:
            ARCChainResult with validation verdict and details.
        """
        if isinstance(message, Message):
            message = message.as_bytes()

        result = ARCChainResult(
            verdict="none",
            verified_at=datetime.now(UTC),
        )

        try:
            arc = dkim.ARC(message)
            instances = self._extract_instances(arc)
            result.instances = instances
            result.chain_length = len(instances)

            if not instances:
                result.verdict = "none"
                return result

            # Use dkimpy's ARC verification
            if self._dns_lookup:
                cv = arc.verify(dnsfunc=self._dns_lookup)
            else:
                cv = arc.verify()

            # Map dkimpy result to our verdict
            if cv == dkim.CV_Pass:
                result.verdict = "pass"
            elif cv == dkim.CV_Fail:
                result.verdict = "fail"
            else:
                result.verdict = "none"

            # Update instance verification status
            for inst in instances:
                inst.verified = result.verdict == "pass"

        except dkim.DKIMException as exc:
            result.verdict = "fail"
            result.errors.append(f"ARC validation error: {exc}")
        except (ValueError, KeyError, AttributeError) as exc:
            result.verdict = "fail"
            result.errors.append(f"ARC parsing error: {exc}")

        return result

    def _extract_instances(self, arc: dkim.ARC) -> list[ARCInstance]:
        """Extract ARC instances from parsed ARC object."""
        instances = []

        try:
            # dkimpy sorts ARC headers by instance number
            arc_headers = arc.sorted_arc_headers()
            if not arc_headers:
                return instances

            # Group headers by instance
            current_instance = None
            current_data: dict = {}

            for header_name, header_value in arc_headers:
                name_lower = header_name.lower()
                # Parse instance number from header value
                instance_num = self._parse_instance(header_value)

                if instance_num is None:
                    continue

                if current_instance != instance_num:
                    if current_data:
                        inst = self._create_instance(current_instance or 0, current_data)
                        if inst:
                            instances.append(inst)
                    current_instance = instance_num
                    current_data = {}

                if name_lower == b"arc-seal":
                    current_data["seal"] = header_value
                elif name_lower == b"arc-message-signature":
                    current_data["ams"] = header_value
                elif name_lower == b"arc-authentication-results":
                    current_data["aar"] = header_value

            # Add final instance
            if current_data and current_instance is not None:
                inst = self._create_instance(current_instance, current_data)
                if inst:
                    instances.append(inst)

        except (AttributeError, TypeError):
            pass

        return sorted(instances, key=lambda x: x.index)

    def _parse_instance(self, header_value: bytes) -> int | None:
        """Parse instance number from ARC header value."""
        try:
            # Look for i=N tag
            tags = dkim.parse_tag_value(header_value)
            if b"i" in tags:
                return int(tags[b"i"])
        except (ValueError, dkim.InvalidTagValueList):
            pass
        return None

    def _create_instance(self, index: int, data: dict) -> ARCInstance | None:
        """Create ARCInstance from parsed header data."""
        seal = data.get("seal")
        if not seal:
            return None

        try:
            tags = dkim.parse_tag_value(seal)
            domain = tags.get(b"d", b"").decode("ascii")
            selector = tags.get(b"s", b"").decode("ascii")
            algorithm = tags.get(b"a", b"rsa-sha256").decode("ascii")
            cv_raw = tags.get(b"cv", b"none").decode("ascii").lower()

            cv: ARCVerdict
            if cv_raw == "pass":
                cv = "pass"
            elif cv_raw == "fail":
                cv = "fail"
            else:
                cv = "none"

            return ARCInstance(
                index=index,
                domain=domain,
                selector=selector,
                algorithm=algorithm,
                cv=cv,
            )
        except (ValueError, dkim.InvalidTagValueList, UnicodeDecodeError):
            return None


def validate_arc(message: bytes | Message) -> ARCChainResult:
    """Convenience function to validate ARC chain.

    Args:
        message: Raw email bytes or parsed Message object.

    Returns:
        ARCChainResult with validation verdict and details.
    """
    validator = ARCValidator()
    return validator.validate(message)


def has_arc_headers(message: bytes | Message) -> bool:
    """Check if message contains ARC headers.

    Args:
        message: Raw email bytes or parsed Message object.

    Returns:
        True if message contains any ARC headers.
    """
    if isinstance(message, Message):
        headers = [h.lower() for h in message.keys()]
    else:
        # Quick byte scan for ARC headers
        message_lower = message.lower()
        return any(
            header in message_lower
            for header in (b"arc-seal:", b"arc-message-signature:", b"arc-authentication-results:")
        )

    return any(
        h in headers for h in ("arc-seal", "arc-message-signature", "arc-authentication-results")
    )
