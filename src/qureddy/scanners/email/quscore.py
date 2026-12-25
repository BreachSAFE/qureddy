# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""QuScore: Email security posture scoring.

Scoring rules per work specification:
- SPF: +20 if -all, +10 if ~all, 0 if +all/?all
- DMARC: +25 if p=reject, +15 if p=quarantine, +5 if p=none
- DKIM: +20 if Ed25519, +15 if RSA-SHA256 ≥2048bit, +10 if RSA-SHA256 <2048bit, +5 if RSA-SHA1
- MTA-STS: +15 if mode=enforce, +5 if mode=testing
- TLS-RPT: +10 if configured
- BIMI: +10 if valid logo
- ARC: +5 if valid chain

Total possible: 100 points
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from qureddy.scanners.email.dns_policy import (
        DMARCRecord,
        MTASTSPolicy,
        SPFRecord,
        TLSRPTRecord,
    )


@dataclass
class QuScoreBreakdown:
    """Detailed breakdown of QuScore components."""

    spf_score: int = 0
    spf_reason: str = ""

    dmarc_score: int = 0
    dmarc_reason: str = ""

    dkim_score: int = 0
    dkim_reason: str = ""

    mta_sts_score: int = 0
    mta_sts_reason: str = ""

    tlsrpt_score: int = 0
    tlsrpt_reason: str = ""

    bimi_score: int = 0
    bimi_reason: str = ""

    arc_score: int = 0
    arc_reason: str = ""

    @property
    def total(self) -> int:
        """Calculate total QuScore."""
        return (
            self.spf_score
            + self.dmarc_score
            + self.dkim_score
            + self.mta_sts_score
            + self.tlsrpt_score
            + self.bimi_score
            + self.arc_score
        )

    @property
    def grade(self) -> str:
        """Letter grade based on total score."""
        total = self.total
        if total >= 90:
            return "A+"
        elif total >= 80:
            return "A"
        elif total >= 70:
            return "B"
        elif total >= 60:
            return "C"
        elif total >= 50:
            return "D"
        else:
            return "F"

    @property
    def summary(self) -> str:
        """Human-readable summary."""
        return f"QuScore: {self.total}/100 (Grade: {self.grade})"

    def as_dict(self) -> dict:
        """Return breakdown as dictionary."""
        return {
            "total": self.total,
            "grade": self.grade,
            "components": {
                "spf": {"score": self.spf_score, "max": 20, "reason": self.spf_reason},
                "dmarc": {"score": self.dmarc_score, "max": 25, "reason": self.dmarc_reason},
                "dkim": {"score": self.dkim_score, "max": 20, "reason": self.dkim_reason},
                "mta_sts": {"score": self.mta_sts_score, "max": 15, "reason": self.mta_sts_reason},
                "tlsrpt": {"score": self.tlsrpt_score, "max": 10, "reason": self.tlsrpt_reason},
                "bimi": {"score": self.bimi_score, "max": 10, "reason": self.bimi_reason},
                "arc": {"score": self.arc_score, "max": 5, "reason": self.arc_reason},
            },
        }


class QuScoreCalculator:
    """Calculate email security posture score."""

    def calculate(
        self,
        spf: "SPFRecord | None" = None,
        dmarc: "DMARCRecord | None" = None,
        dkim_algorithm: str | None = None,
        dkim_key_bits: int | None = None,
        mta_sts: "MTASTSPolicy | None" = None,
        tlsrpt: "TLSRPTRecord | None" = None,
        bimi_valid: bool = False,
        arc_valid: bool = False,
    ) -> QuScoreBreakdown:
        """Calculate QuScore from email security evidence."""
        breakdown = QuScoreBreakdown()

        # SPF scoring
        self._score_spf(breakdown, spf)

        # DMARC scoring
        self._score_dmarc(breakdown, dmarc)

        # DKIM scoring
        self._score_dkim(breakdown, dkim_algorithm, dkim_key_bits)

        # MTA-STS scoring
        self._score_mta_sts(breakdown, mta_sts)

        # TLS-RPT scoring
        self._score_tlsrpt(breakdown, tlsrpt)

        # BIMI scoring
        self._score_bimi(breakdown, bimi_valid)

        # ARC scoring
        self._score_arc(breakdown, arc_valid)

        return breakdown

    def _score_spf(self, breakdown: QuScoreBreakdown, spf: "SPFRecord | None") -> None:
        """Score SPF configuration."""
        if spf is None:
            breakdown.spf_score = 0
            breakdown.spf_reason = "No SPF record found"
            return

        from qureddy.scanners.email.dns_policy import SPFQualifier

        if spf.all_qualifier == SPFQualifier.FAIL:
            breakdown.spf_score = 20
            breakdown.spf_reason = "Strict policy (-all)"
        elif spf.all_qualifier == SPFQualifier.SOFTFAIL:
            breakdown.spf_score = 10
            breakdown.spf_reason = "Moderate policy (~all)"
        elif spf.all_qualifier in (SPFQualifier.PASS, SPFQualifier.NEUTRAL):
            breakdown.spf_score = 0
            breakdown.spf_reason = "Permissive policy - authentication bypass possible"
        else:
            breakdown.spf_score = 5
            breakdown.spf_reason = "No all mechanism defined"

    def _score_dmarc(self, breakdown: QuScoreBreakdown, dmarc: "DMARCRecord | None") -> None:
        """Score DMARC configuration."""
        if dmarc is None:
            breakdown.dmarc_score = 0
            breakdown.dmarc_reason = "No DMARC record found"
            return

        from qureddy.scanners.email.dns_policy import DMARCPolicy

        if dmarc.policy == DMARCPolicy.REJECT:
            breakdown.dmarc_score = 25
            breakdown.dmarc_reason = "Reject policy"
        elif dmarc.policy == DMARCPolicy.QUARANTINE:
            breakdown.dmarc_score = 15
            breakdown.dmarc_reason = "Quarantine policy"
        elif dmarc.policy == DMARCPolicy.NONE:
            breakdown.dmarc_score = 5
            breakdown.dmarc_reason = "Monitor-only policy (p=none)"
        else:
            breakdown.dmarc_score = 0
            breakdown.dmarc_reason = "Unknown policy"

    def _score_dkim(
        self,
        breakdown: QuScoreBreakdown,
        algorithm: str | None,
        key_bits: int | None,
    ) -> None:
        """Score DKIM configuration."""
        if algorithm is None:
            breakdown.dkim_score = 0
            breakdown.dkim_reason = "No DKIM signature found"
            return

        algorithm = algorithm.lower()

        if algorithm == "ed25519-sha256":
            breakdown.dkim_score = 20
            breakdown.dkim_reason = "Ed25519 (quantum-resistant preparation)"
        elif algorithm == "rsa-sha256":
            if key_bits and key_bits >= 2048:
                breakdown.dkim_score = 15
                breakdown.dkim_reason = f"RSA-SHA256 with {key_bits}-bit key"
            else:
                breakdown.dkim_score = 10
                bits_str = f"{key_bits}-bit" if key_bits else "unknown size"
                breakdown.dkim_reason = f"RSA-SHA256 with {bits_str} key (below 2048-bit)"
        elif algorithm == "rsa-sha1":
            breakdown.dkim_score = 5
            breakdown.dkim_reason = "RSA-SHA1 (deprecated - weak hash)"
        else:
            breakdown.dkim_score = 0
            breakdown.dkim_reason = f"Unknown algorithm: {algorithm}"

    def _score_mta_sts(
        self,
        breakdown: QuScoreBreakdown,
        mta_sts: "MTASTSPolicy | None",
    ) -> None:
        """Score MTA-STS configuration."""
        if mta_sts is None:
            breakdown.mta_sts_score = 0
            breakdown.mta_sts_reason = "No MTA-STS policy found"
            return

        from qureddy.scanners.email.dns_policy import MTASTSMode

        if mta_sts.mode == MTASTSMode.ENFORCE:
            breakdown.mta_sts_score = 15
            breakdown.mta_sts_reason = "Enforce mode"
        elif mta_sts.mode == MTASTSMode.TESTING:
            breakdown.mta_sts_score = 5
            breakdown.mta_sts_reason = "Testing mode"
        else:
            breakdown.mta_sts_score = 0
            breakdown.mta_sts_reason = "No enforcement"

    def _score_tlsrpt(
        self,
        breakdown: QuScoreBreakdown,
        tlsrpt: "TLSRPTRecord | None",
    ) -> None:
        """Score TLS-RPT configuration."""
        if tlsrpt is None or not tlsrpt.is_configured:
            breakdown.tlsrpt_score = 0
            breakdown.tlsrpt_reason = "No TLS-RPT reporting configured"
            return

        breakdown.tlsrpt_score = 10
        breakdown.tlsrpt_reason = f"Reporting configured ({len(tlsrpt.rua)} destination(s))"

    def _score_bimi(self, breakdown: QuScoreBreakdown, bimi_valid: bool) -> None:
        """Score BIMI configuration."""
        if bimi_valid:
            breakdown.bimi_score = 10
            breakdown.bimi_reason = "Valid BIMI logo"
        else:
            breakdown.bimi_score = 0
            breakdown.bimi_reason = "No BIMI or invalid logo"

    def _score_arc(self, breakdown: QuScoreBreakdown, arc_valid: bool) -> None:
        """Score ARC configuration."""
        if arc_valid:
            breakdown.arc_score = 5
            breakdown.arc_reason = "Valid ARC chain"
        else:
            breakdown.arc_score = 0
            breakdown.arc_reason = "No ARC or invalid chain"
