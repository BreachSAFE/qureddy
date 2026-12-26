# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Live or saved SMTP session → connection evidence + typed peer verdict → finding."""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.models import Confidence, Evidence, Finding, ObservationType, Readiness, Severity
from qureddy.scanners.email.posture_facts import receiver_authentication_facts

if TYPE_CHECKING:
    from qureddy.core.email_policy import DeliveryContext, MailPolicy, MailRoute
    from qureddy.core.models import Asset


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
