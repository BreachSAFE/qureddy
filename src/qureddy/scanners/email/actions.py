# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""DNSSEC findings + email evidence reasons → prioritized action → every output."""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.rules import rule_text
from qureddy.core.vocabulary import AxisStatus, Confidence, HygieneStatus

if TYPE_CHECKING:
    from qureddy.core.models import Finding

TRANSPORT_ISSUES = {
    "smtp_plaintext": rule_text("email.smtp.session", "remediation", outcome="plaintext"),
    "smtp_certificate_fail": rule_text("email.smtp.certificate_verification_failed", "remediation"),
    "smtp_starttls_failed": rule_text(
        "email.smtp.session", "remediation", outcome="starttls_failed"
    ),
    "smtp_starttls_unavailable": rule_text("email.smtp.starttls_not_advertised", "remediation"),
    "smtp_exchange_policy": "Replace the deprecated TLS 1.2 exchange on this route.",
    "deprecated_protocol_observed": "Disable obsolete TLS versions and verify a new SMTP session.",
    "weak_classical_algorithm_observed": "Replace the weak cipher used on this SMTP hop.",
}
_MESSAGE_ISSUES = {
    "missing_from": "Export the original message including the From header.",
    "invalid_from": "Check the original From header for an unambiguous author.",
    "nul_header": "Obtain an intact original message before checking its signatures.",
    "malformed_dkim": "Check DKIM tags and encoding on the original message.",
    "dkim_prohibited": "Replace the prohibited DKIM signing method or key and verify a new message.",
    "dkim_fail": "Check the failed DKIM signature against the original message and signing key.",
    "dkim_below_recommendation": "Replace the undersized DKIM key and verify a new message.",
    "receiver_dkim_fail": "Review the receiver's DKIM failure against the original message.",
    "receiver_compauth_fail": "Review the receiver's composite authentication reason.",
    "receiver_spf_fail": "Review the receiver's SPF result for the checked identity.",
    "receiver_dmarc_fail": "Check sender alignment against the receiver's DMARC result.",
    "dkim_unsigned": rule_text("email.dkim.unsigned", "remediation"),
}
_ROUTE_ISSUES = {
    "tlsa_mismatch": "Check the recorded TLSA mismatch for the recipient MX.",
    "sts_mx_mismatch": "Check the recipient MX against the saved MTA-STS policy.",
}


_NON_DELIVERY_ACTIONS = {
    "smtp_connection_failed": "Check the server name, port, TLS mode and certificate trust.",
    "postmaster_parent_only": "Supply a Postmaster compliance report for the exact child domain.",
    "postmaster_requirement_needs_work": "Review the requirements flagged by Postmaster for this domain.",
    "postmaster_error": "Obtain the unavailable Postmaster response for the requested scope.",
    "postmaster_partial": "Include the remaining Postmaster pages for the requested dates.",
    "postmaster_missing_rates": "Supply the missing Postmaster dates and metrics.",
    "postmaster_no_rates": "Supply a Postmaster report with measurements for the requested dates.",
    "null_mx": "Confirm the domain is intended to accept no incoming mail.",
    "email.spf.unassessed": "Retry the SPF TXT lookup to confirm the policy.",
    "email.spf.missing": "Confirm the sending domain has an SPF policy in DNS.",
    "email.spf.invalid": "Check the SPF record for conflicting or invalid entries.",
    "email.spf.delegated": "Check the SPF redirect target before grading the fallback policy.",
    "email.dmarc.unassessed": "Confirm the applicable DMARC policy and its DNS response.",
    "email.mta_sts.unassessed": "Check the MTA-STS indicator in DNS.",
    "email.mta_sts.fetch_failed": "Check HTTPS policy access and the MTA-STS certificate.",
    "email.mta_sts.mx_unknown": "Compare the MTA-STS policy with the recipient MX names.",
    "email.tls_rpt.unassessed": "Check the TLS-RPT publication in DNS.",
    "email.dane.unassessed": "Check the recipient MX and DNSSEC proof for its SMTP TLSA records.",
    "email_dns": "To assess delivery encryption, include a recorded SMTP session.",
}
_COVERAGE_ACTIONS = {
    "dkim_unchecked": "Verify this message with an independently trusted DKIM key.",
    "dkim_temporary_error": "Obtain a conclusive DKIM verifier result for this message.",
    "classical_kex_negotiated": "Review hybrid key exchange support on this SMTP route.",
    "verified_classical_dkim": "Plan for future signature forgery risk. Ask your provider about post-quantum DKIM migration.",
    "smtp_connection_verified": "Check the mail domain separately for published policy.",
}


def _coverage_action(reasons: set[str], exchange: AxisStatus) -> str:
    actions = _COVERAGE_ACTIONS if "email_local" in reasons else _NON_DELIVERY_ACTIONS
    for code, action in actions.items():
        if code in reasons:
            return action
    return _session_action(reasons, exchange)


def _session_action(reasons: set[str], exchange: AxisStatus) -> str:
    """Ask for the next missing part of an applicable delivery."""
    if exchange is AxisStatus.UNKNOWN:
        return rule_text("email.delivery", "remediation")
    if reasons.intersection({"smtp_certificate_unchecked", "smtp_certificate_unknown"}):
        return "Collect the SMTP peer certificate check for this hop."
    if "dkim_unexamined" in reasons:
        return rule_text("email.dkim.unexamined", "remediation")
    return "Compare the saved delivery with independent records for other mail routes."


def next_action(
    reasons: set[str], exchange: AxisStatus, dnssec: tuple[Finding, ...]
) -> tuple[HygieneStatus, str]:
    """Preserve the DNS mapper's attribution and remediation ahead of coverage advice."""
    if dnssec:
        # Prefer a direct check and break ties by question, independent of input order.
        issue = min(
            dnssec,
            key=lambda row: (row.confidence is not Confidence.HIGH, row.probe_identity or row.id),
        )
        action = f"{issue.title}. {issue.remediation}" if issue.remediation else issue.title
        return HygieneStatus.ACTION_NEEDED, action
    for code, action in (TRANSPORT_ISSUES | _ROUTE_ISSUES | _MESSAGE_ISSUES).items():
        if code in reasons:
            return HygieneStatus.ACTION_NEEDED, action
    return HygieneStatus.UNKNOWN, _coverage_action(reasons, exchange)
