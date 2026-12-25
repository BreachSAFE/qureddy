# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Bounded file and stream adapters → one domain-bound receipt with related observations."""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING

from qureddy.core.email import EmailReceipt
from qureddy.core.errors import TargetParseError
from qureddy.core.models import EmailDomainTarget
from qureddy.scanners.email.detect import INPUT_HINT, is_message
from qureddy.scanners.email.eml import parse_message
from qureddy.scanners.email.exchange import normalize_exchange
from qureddy.scanners.email.message_format import MAX_MESSAGE_BYTES
from qureddy.scanners.email.postmaster import PostmasterExport

if TYPE_CHECKING:
    from typing import BinaryIO

    from qureddy.scanners.email.profile import EmailProfile


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Reject ambiguous JSON before a second domain or measurement replaces the first."""
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate field in email evidence")
    return result


def _parse_receipt(raw: bytes) -> EmailReceipt:
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except RecursionError as exc:
        raise ValueError("excessive receipt nesting") from exc
    if not isinstance(data, dict):
        raise ValueError("expected a JSON object")
    _normalize_exports(data)
    receipt = EmailReceipt.model_validate(data)
    # A receipt cannot assert header observations that require the original bytes.
    for row in receipt.messages:
        if any((row.arc, row.content_protection, row.received_protocols, row.format_issues)):
            raise ValueError("ARC, MIME, trace and format observations require an original message")
    return receipt


def _normalize_exports(data: dict[str, object]) -> None:
    """Reject competing sources before translating a single provider response."""
    if "postmaster_v2" in data:
        if "postmaster" in data:
            raise ValueError("provide a single Postmaster source")
        data["postmaster"] = PostmasterExport.model_validate(data.pop("postmaster_v2")).normalize()
    if "exchange" in data:
        if "local" in data or "deliveries" in data:
            raise ValueError("provide only one delivery source")
        data["local"] = normalize_exchange(data.pop("exchange"))


def _bounded_input(path: Path | BinaryIO) -> tuple[Path | None, bytes]:
    """Apply the same byte bound to regular files and streams."""
    if isinstance(path, Path):
        if not path.is_file():
            raise TargetParseError("expected a regular .eml or JSON file")
        with path.open("rb") as stream:
            raw = stream.read(MAX_MESSAGE_BYTES + 1)
        source = path
    else:
        raw = path.read(MAX_MESSAGE_BYTES + 1)
        source = None
    if not raw:
        raise TargetParseError(INPUT_HINT)
    if len(raw) > MAX_MESSAGE_BYTES:
        raise TargetParseError("email input exceeds 4 MiB")
    return source, raw


def _read_message(
    source: Path | None, raw: bytes, key_file: Path | None, profile: EmailProfile | None
) -> EmailReceipt:
    """Allow unbound format findings for named .eml files only."""
    standalone = source is not None and source.suffix.lower() == ".eml"
    return parse_message(
        raw, key_file=key_file, profile=profile, recovery="report" if standalone else "siblings"
    )


def _read_receipt(
    path: Path | BinaryIO, key_file: Path | None, profile: EmailProfile | None
) -> EmailReceipt:
    """Only an explicit receipt file can supply trusted verifier statements."""
    source, raw = _bounded_input(path)
    if is_message(source, raw):
        return _read_message(source, raw, key_file, profile)
    if key_file is not None:
        raise TargetParseError("--dkim-key requires a message, not a saved receipt")
    return _parse_receipt(raw)


def _target(receipt: EmailReceipt, domain: str | None) -> EmailDomainTarget:
    """Bind all sources to the author or provider, never to a delegated DKIM signer."""
    authors = tuple(row.context().author_domain for row in receipt.messages)
    google = receipt.postmaster
    provider = google.domain if google and google.supplied else None
    if not any((authors, receipt.dns, provider)):
        raise TargetParseError("no email evidence supplied")
    sources = (domain, receipt.domain, *authors, provider)
    requested = next((value for value in sources if value), None)
    if not requested:
        raise TargetParseError("missing author or Postmaster domain")
    host = requested.lower().removesuffix(".")
    _check_domains(host, *authors, google.domain if google else None, receipt.domain)
    return EmailDomainTarget(host=host, original_input=requested, locator=f"email://{host}")


def _check_domains(host: str, *supplied: str | None) -> None:
    """Every supplied scope must agree, including a mixed provider and message report."""
    if any(name is not None and name.lower().removesuffix(".") != host for name in supplied):
        raise TargetParseError("domain mismatch")


def read_email(
    domain: str | None,
    path: Path | BinaryIO,
    key_file: Path | None,
    profile: EmailProfile | None = None,
) -> tuple[EmailDomainTarget, EmailReceipt]:
    """Apply one scope check to message, Google and delivery imports."""
    receipt = _read_receipt(path, key_file, profile)
    if receipt.local and receipt.local.unbound_message:
        if domain or not receipt.local.message_sha256:
            raise TargetParseError("cannot confirm the expected domain from these headers")
        return EmailDomainTarget.for_message(receipt.local.run_id), receipt
    return _target(receipt, domain), receipt
