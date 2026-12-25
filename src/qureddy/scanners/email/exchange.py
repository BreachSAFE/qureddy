# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Explicitly trusted exports → one normalized local receipt (#1605).

Microsoft 365 / Exchange Online → receiver-reported results only
Exchange Server → one sanitized 15.x SMTP Send or Receive log
Raw messages never opt into this adapter (RFC 8601 §1.2). The operator must
independently establish the source of each exported result before import.
"""

from __future__ import annotations

import re
from typing import Literal

from pydantic import AwareDatetime, Field, StrictBool

from qureddy.core.email_policy import Digest, Label, MailPolicy, MailRecord
from qureddy.core.target_models import HOSTNAME_PATTERN, is_ip_literal
from qureddy.scanners.email.exchange_log import exchange_session


def _domain(value: str) -> str:
    host = value.lower().removesuffix(".")
    if not HOSTNAME_PATTERN.fullmatch(host) or is_ip_literal(host):
        raise ValueError("expected an Exchange domain")
    return host


class _Export(MailRecord):
    trusted: StrictBool
    author_domain: Label
    run_id: str = Field(pattern=r"^[0-9a-f]{32}$")

    def identity(self) -> dict[str, object]:
        """Only accept an operator's explicit attestation for this record."""
        if not self.trusted:
            raise ValueError("Exchange export requires a trusted receiver")
        return {"run_id": self.run_id, "author_domain": _domain(self.author_domain)}


class _Receiver(_Export):
    kind: Literal["microsoft365", "exchange-online"]
    message_sha256: Digest
    authserv_id: Label
    observed_at: AwareDatetime
    authentication_results: str = Field(min_length=1, max_length=8192, repr=False)


class _Server(_Export):
    kind: Literal["exchange-server"]
    message_sha256: Digest | None = None
    role: Literal["relay", "submission"] | None = None
    receiver_host: Label | None = None
    recipient_domain: Label | None = None
    protocol_log: str = Field(min_length=1, max_length=1048576, repr=False)


def _terms(clause: str) -> dict[str, str]:
    """A sanitized method and its properties must each have one unambiguous value."""
    terms: dict[str, str] = {}
    for token in clause.split():
        key, separator, value = token.partition("=")
        if not key or not separator or not value or key in terms:
            raise ValueError("invalid Exchange authentication property")
        terms[key] = value
    if not terms:
        raise ValueError("empty Exchange result")
    return terms


def _claims(clause: str, author: str) -> dict[str, str]:
    """Microsoft Learn message-headers-eop-mdo separates action from disposition."""
    terms = _terms(clause)
    method = next(iter(terms))
    verdict = terms.pop(method)
    claims = {f"receiver_{method}": verdict}
    if method == "spf" and set(terms) == {"smtp.mailfrom"}:
        claims.update(spf_identity="mailfrom", spf_domain=_domain(terms.pop("smtp.mailfrom")))
    elif method == "dkim":
        if "header.d" in terms:
            claims["receiver_signer"] = _domain(terms.pop("header.d"))
    elif method == "dmarc":
        if _domain(terms.pop("header.from", "")) != author:
            raise ValueError("Exchange DMARC author mismatch")
        if "action" in terms:
            claims["receiver_action"] = terms.pop("action")
    elif method == "compauth":
        if "reason" in terms:
            claims["receiver_compauth_reason"] = terms.pop("reason")
    else:
        raise ValueError("unsupported Exchange authentication method")
    if terms:
        raise ValueError("unexpected Exchange authentication property")
    return claims


def _receiver(record: _Receiver) -> dict[str, object]:
    payload = record.identity()
    author = _domain(record.author_domain)
    source = _domain(record.authserv_id)
    raw = record.authentication_results
    if not raw.isascii() or not raw.replace("\t", " ").isprintable():
        raise ValueError("expected a single sanitized Exchange field value")
    cleaned = re.sub(r"\([^()]*\)", " ", raw.lower()).strip()
    clauses = cleaned.removesuffix(";").split(";")
    if "=" not in clauses[0] and _domain(clauses.pop(0).strip()) != source:
        raise ValueError("Exchange authentication source mismatch")
    results: dict[str, str] = {}
    for clause in clauses:
        claims = _claims(clause, author)
        if results.keys() & claims.keys():
            raise ValueError("duplicate Exchange result")
        results.update(claims)
    policy = MailPolicy.model_validate(
        {**results, "observed_at": record.observed_at, "authserv_id": source}
    )
    payload.update(source=record.kind, message_sha256=record.message_sha256, policy=policy)
    return payload


def _server(record: _Server) -> dict[str, object]:
    payload = record.identity()
    session = exchange_session(record.protocol_log)
    host = _domain(record.receiver_host) if record.receiver_host else None
    payload.update(
        source=record.kind,
        message_sha256=record.message_sha256,
        transport=session.model_copy(update={"receiver_host": host, "role": record.role}),
    )
    if record.recipient_domain:
        if not host:
            raise ValueError("Exchange route requires an MX host")
        payload["route"] = {
            "observed_at": session.utc,
            "recipient_domain": _domain(record.recipient_domain),
            "mx": host,
        }
    return payload


def normalize_exchange(export: object) -> dict[str, object]:
    """Translate a sanitized, attributed export without retaining raw log or header text."""
    if isinstance(export, dict) and export.get("kind") == "exchange-server":
        return _server(_Server.model_validate(export))
    return _receiver(_Receiver.model_validate(export))
