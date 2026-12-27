# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""SMTP session → negotiation and peer evidence → linked email and TLS findings."""

from __future__ import annotations

import ssl
from typing import TYPE_CHECKING

from qureddy.core.coverage import CoverageReceipt, CoverageState, FailureCategory
from qureddy.core.email_scope import LIVE_SMTP_SOURCE
from qureddy.core.errors import QureddyError
from qureddy.core.models import Confidence, Evidence, Finding, ObservationType, Readiness, Severity
from qureddy.scanners.email.posture_facts import receiver_authentication_facts
from qureddy.scanners.tls._presented_chain import presented_chain
from qureddy.scanners.tls.cert_probe import parse_certificate
from qureddy.scanners.tls.openssl_probe.resolver import resolve_openssl_with_capability

if TYPE_CHECKING:
    from datetime import datetime

    from qureddy.core.certificate import CertificateObservation
    from qureddy.core.email_policy import DeliveryContext, MailPolicy, MailRoute
    from qureddy.core.models import Asset, OpenSSLDependency

_CERTIFICATE_SCOPE = "SMTP peer certificate"


def session_evidence(
    local: DeliveryContext, asset: Asset, *, source: str | None = None
) -> Evidence:
    """Bind one measured connection or a saved context to its own asset."""
    session = local.transport
    # Keep incomplete parameters on the receipt. Promoting even a lone group
    # to shared crypto evidence would classify it as a negotiated exchange.
    if session and session.has_negotiation:
        protocol, kind, observation = "tls", "tls.negotiation", ObservationType.NEGOTIATED
        version, cipher, group = session.tls, session.cipher, session.group
    else:
        protocol, kind, observation = "email", "email.delivery", ObservationType.OBSERVED
        version = cipher = group = None
    return Evidence(
        id="mail-delivery",
        asset_id=asset.id,
        protocol=protocol,
        evidence_type=kind,
        observation_type=observation,
        source=source
        or local.source
        or ("Imported SMTP session" if session else "Imported message context"),
        email=local,
        protocol_version=version,
        cipher_suite=cipher,
        negotiated_group=group,
        notes=() if asset.asset_type == "email.smtp" else (f"Delivery {local.run_id}",),
    )


def _delivery_description(local: DeliveryContext, detail: str) -> str:
    """Include explicit receiver claims in flat projections without inferring any pass."""
    facts = [detail]
    if (policy := local.policy) and policy.authserv_id:
        facts.append(_receiver_description(policy))
    if route := local.route:
        facts.append(_route_description(route))
    return " ".join(facts)


def _receiver_description(policy: MailPolicy) -> str:
    detail = (
        f"Receiver {policy.authserv_id} reported SPF {policy.receiver_spf or 'unknown'}, "
        f"DMARC {policy.receiver_dmarc or 'unknown'} and "
        f"disposition {policy.receiver_disposition or 'unknown'}."
    )

    return " ".join((detail, *receiver_authentication_facts(policy)))


def _route_description(route: MailRoute) -> str:
    return (
        f"Recorded MX {route.mx} for {route.recipient_domain}. "
        f"MTA-STS retrieval {route.sts_fetch or 'unknown'}, "
        f"DNSSEC {route.dnssec or 'unknown'}, TLSA {route.tlsa or 'unknown'}."
    )


def session_record(local: DeliveryContext, asset: Asset, evidence: Evidence) -> Finding:
    """Use the same outcome identity for live and imported transport evidence."""
    session = local.transport
    if session:
        rule = "email.smtp.session"
        # The finding type distinguishes outcomes with no TLS parameters.
        finding_type = f"{rule}.{session.outcome}"
        title = f"SMTP session · {asset.display_name} · {session.outcome_label}"
        origin = (
            "Verified SMTP connection. No mail sent"
            if asset.asset_type == "email.smtp"
            else "One saved SMTP session"
        )
        detail = f"{origin}. {session.outcome_label}."
        if session.certificate_validation:
            detail += f" Peer certificate validation {session.certificate_validation}."
        if evidence.evidence_type == "tls.negotiation":
            detail += f" Key exchange group {evidence.negotiated_group or 'unreported'}."
    else:
        rule = finding_type = "email.delivery"
        title = f"Mail delivery · {asset.display_name}"
        detail = "No SMTP session supplied. Transport security is unknown."
    return Finding(
        id="mail-context",
        asset_id=asset.id,
        evidence_ids=(evidence.id,),
        certificate_validation=session.certificate_validation if session else None,
        rule_id=rule,
        finding_type=finding_type,
        title=title,
        description=_delivery_description(local, detail),
        severity=Severity.INFO,
        readiness=Readiness.UNKNOWN,
        confidence=Confidence.MEDIUM,
        protocol=evidence.protocol,
        protocol_version=evidence.protocol_version,
        negotiated_group=evidence.negotiated_group,
    )


def _unavailable(reason: str) -> CoverageReceipt:
    """An inventory gap cannot undo the peer verification performed by Python."""
    return CoverageReceipt(
        collector="SMTP", scope=_CERTIFICATE_SCOPE, state=CoverageState.FAILED, reason=reason
    )


def smtp_certificate(
    asset: Asset, der: bytes | None, *, now: datetime, timeout_seconds: int
) -> tuple[tuple[Evidence, ...], tuple[Finding, ...], CoverageReceipt, OpenSSLDependency | None]:
    """Parse only the authenticated leaf. Keep issuer key size and handshake signature separate."""
    if not der:
        return (), (), _unavailable("Verified socket returned no leaf certificate."), None
    try:
        path, dependency = resolve_openssl_with_capability(None, timeout_seconds=timeout_seconds)
    except OSError, QureddyError:
        return (), (), _unavailable("Leaf inventory requires a supported local OpenSSL."), None
    pem = ssl.DER_cert_to_PEM_cert(der)
    try:
        cert = parse_certificate(path, pem, timeout_seconds=timeout_seconds)
    except OSError, QureddyError, ValueError:
        cert = None
    if not cert or not cert.serial:
        return (), (), _unavailable("Could not read the verified peer certificate."), dependency
    return _certificate_inventory(asset, cert, pem, dependency, now)


def _certificate_inventory(
    asset: Asset,
    cert: CertificateObservation,
    pem: str,
    dependency: OpenSSLDependency,
    now: datetime,
) -> tuple[tuple[Evidence, ...], tuple[Finding, ...], CoverageReceipt, OpenSSLDependency]:
    """Use the same evidence and finding builders as TLS without reconnecting."""
    rows, findings = presented_chain(
        asset, [(cert, pem)], runtime="Python-ssl", source=LIVE_SMTP_SOURCE, now=now
    )
    if rows[0].certificate is None:
        return (), (), _unavailable("Could not validate peer certificate details."), dependency
    coverage = CoverageReceipt(
        collector="SMTP",
        runtime=dependency.name,
        scope=_CERTIFICATE_SCOPE,
        state=CoverageState.COMPLETE,
        reason="Parsed the leaf from the verified connection.",
    )
    return tuple(rows), findings, coverage, dependency


def submission_failure_finding(evidence: Evidence) -> Finding | None:
    """Report only the client's verification result or the observed EHLO omission."""
    if evidence.evidence_type != "email.smtp.connection":
        return None
    category = evidence.failure_category
    verification_failed = category is FailureCategory.TLS_CERTIFICATE_VERIFICATION_FAILED
    if verification_failed:
        rule = "email.smtp.certificate_verification_failed"
        title = "SMTP certificate verification failed"
        detail = "This client could not verify the peer certificate or server identity."
    elif category is FailureCategory.SMTP_STARTTLS_NOT_ADVERTISED:
        rule = "email.smtp.starttls_not_advertised"
        title = "SMTP STARTTLS was not advertised"
        detail = "The EHLO response omitted STARTTLS. The client stopped without sending mail."
    else:
        return None
    return Finding(
        id="mail-connection-failure",
        asset_id=evidence.asset_id,
        evidence_ids=(evidence.id,),
        certificate_validation="fail" if verification_failed else None,
        rule_id=rule,
        finding_type=rule,
        title=title,
        description=detail,
        severity=Severity.INFO,
        readiness=Readiness.UNKNOWN,
        confidence=Confidence.HIGH,
        protocol=evidence.protocol,
    )
