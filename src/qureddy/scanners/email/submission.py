# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""One SMTP connection → verified MailSession and peer DER, or a coverage failure.

No mail, authentication, capability inventory or plaintext retry. The server's
free-form replies never enter a report. A new EHLO follows the TLS boundary.
"""

from __future__ import annotations

import smtplib
import ssl
from contextlib import closing, suppress
from datetime import UTC, datetime
from ipaddress import IPv6Address, ip_address
from typing import TYPE_CHECKING

from qureddy.core.coverage import CoverageReceipt, CoverageState, FailureCategory
from qureddy.core.email_policy import MailSession

if TYPE_CHECKING:
    from qureddy.core.models import ScanTarget

SMTP_TIMEOUT_SECONDS = 8
_EHLO_OK = 250  # RFC 5321 §4.1.1.1
_LIVE_SOURCE = "Verified SMTP connection"
type _VerifiedSession = tuple[MailSession, bytes | None]


def _connect(target: ScanTarget, context: ssl.SSLContext) -> smtplib.SMTP:
    """Supply the host at construction so STARTTLS uses it for peer verification."""
    if target.starttls_mode is None:
        return smtplib.SMTP_SSL(
            target.host,
            target.port,
            local_hostname="localhost",
            timeout=SMTP_TIMEOUT_SECONDS,
            context=context,
        )
    return smtplib.SMTP(
        target.host, target.port, local_hostname="localhost", timeout=SMTP_TIMEOUT_SECONDS
    )


def _greet(client: smtplib.SMTP) -> None:
    """Use a local address literal instead of disclosing the workstation hostname."""
    if not client.sock:
        raise smtplib.SMTPServerDisconnected
    local = ip_address(client.sock.getsockname()[0])
    name = f"[IPv6:{local}]" if isinstance(local, IPv6Address) else f"[{local}]"
    code, _ = client.ehlo(name)
    if code != _EHLO_OK:
        raise smtplib.SMTPHeloError(code, "EHLO failed")


def _session(target: ScanTarget, client: smtplib.SMTP) -> _VerifiedSession:
    """Record the negotiated values, never infer a KEX group from the cipher."""
    sock = client.sock
    if not isinstance(sock, ssl.SSLSocket):
        raise ssl.SSLError("TLS session unavailable")
    cipher, version = sock.cipher(), sock.version()
    if not cipher or not version:
        raise ssl.SSLError("TLS parameters unavailable")
    source, peer = sock.getsockname(), sock.getpeername()
    checked = datetime.now(UTC)
    session = MailSession(
        utc=checked,
        client_ip=ip_address(source[0]),
        client_port=source[1],
        receiver_ip=ip_address(peer[0]),
        receiver_port=peer[1],
        receiver_host=target.sni,
        role="submission" if target.port in {465, 587} else None,
        mode="starttls" if target.starttls_mode else "implicit",
        starttls_advertised=True if target.starttls_mode else None,
        tls=version,
        cipher=cipher[0],
        group=sock.group(),
        certificate_validation="pass",
        certificate_validator="Python-ssl",
        certificate_validated_at=checked,
    )
    # A second connection could return a different certificate.
    return session, sock.getpeercert(binary_form=True)


def _verified_session(target: ScanTarget) -> _VerifiedSession:
    """RFC 3207 §4.2 resets SMTP state. RFC 8314 §3.3 permits either TLS mode."""
    context = ssl.create_default_context()
    context.hostname_checks_common_name = False
    with closing(_connect(target, context)) as client:
        if target.starttls_mode:
            _greet(client)
            client.starttls(context=context)
        _greet(client)
        connection = _session(target, client)
        # A peer closing during QUIT cannot undo the completed TLS and EHLO.
        with suppress(OSError):
            client.quit()
        return connection


def connect_smtp(target: ScanTarget) -> tuple[_VerifiedSession | None, CoverageReceipt]:
    """Keep connection failures scoped to the client attempt, outside numeric scoring."""
    try:
        connection = _verified_session(target)
    except ssl.SSLCertVerificationError:
        category = FailureCategory.TLS_CERTIFICATE_VERIFICATION_FAILED
        reason = "SMTP certificate or server identity could not be verified."
    except smtplib.SMTPNotSupportedError:
        # Only starttls() can raise this here. A rejected STARTTLS command
        # after advertisement is an SMTP response error instead.
        category = FailureCategory.SMTP_STARTTLS_NOT_ADVERTISED
        reason = "The SMTP EHLO response did not advertise STARTTLS. No plaintext fallback."
    except ssl.SSLError:
        category = FailureCategory.TLS_HANDSHAKE_FAILED
        reason = "SMTP TLS negotiation failed."
    except smtplib.SMTPException:
        category = FailureCategory.SMTP_PROTOCOL_FAILED
        reason = "SMTP session could not be established."
    except OSError:
        category = FailureCategory.TARGET_CONNECT_FAILED
        reason = "Could not connect to the SMTP service."
    else:
        return connection, CoverageReceipt(
            collector="SMTP",
            scope="SMTP session",
            state=CoverageState.COMPLETE,
            reason=f"{_LIVE_SOURCE}. No message sent.",
        )
    return None, CoverageReceipt(
        collector="SMTP",
        scope="SMTP session",
        state=CoverageState.FAILED,
        failure_category=category,
        reason=reason,
    )
