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
from qureddy.scanners.email.postmaster import PostmasterExport

if TYPE_CHECKING:
    from typing import BinaryIO

_MAX_BYTES = 4 * 1024 * 1024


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
    if isinstance(data, dict) and "postmaster_v2" in data:
        if "postmaster" in data:
            raise ValueError("provide a single Postmaster source")
        data["postmaster"] = PostmasterExport.model_validate(data.pop("postmaster_v2")).normalize()
    if isinstance(data, dict) and "exchange" in data:
        if "local" in data or "deliveries" in data:
            raise ValueError("provide only one delivery source")
        data["local"] = normalize_exchange(data.pop("exchange"))
    return EmailReceipt.model_validate(data)


def _read_receipt(path: Path | BinaryIO, key_file: Path | None) -> EmailReceipt:
    """Only an explicit receipt file can supply trusted verifier statements."""
    if isinstance(path, Path):
        if not path.is_file():
            raise TargetParseError("expected a regular .eml or JSON file")
        with path.open("rb") as stream:
            raw = stream.read(_MAX_BYTES + 1)
        source = path
    else:
        raw = path.read(_MAX_BYTES + 1)
        source = None
    if not raw:
        raise TargetParseError(INPUT_HINT)
    if len(raw) > _MAX_BYTES:
        raise TargetParseError("email input exceeds 4 MiB")
    if is_message(source, raw):
        return parse_message(raw, key_file=key_file)
    if key_file is not None:
        raise TargetParseError("--dkim-key requires a message, not a saved receipt")
    return _parse_receipt(raw)


def _target(receipt: EmailReceipt, domain: str | None) -> EmailDomainTarget:
    """Bind all sources to the author or provider, never to a delegated DKIM signer."""
    authors = tuple(row.context().author_domain for row in receipt.messages)
    google = receipt.postmaster
    if not (authors or receipt.dns or (google and google.supplied)):
        raise TargetParseError("no email evidence supplied")
    provider = google.domain if google else None
    requested = domain or receipt.domain or next(iter(authors), None) or provider
    if not requested:
        raise TargetParseError("missing author or Postmaster domain")
    host = requested.lower().removesuffix(".")
    _check_domains(host, *authors, provider, receipt.domain)
    return EmailDomainTarget(host=host, original_input=requested, locator=f"email://{host}")


def _check_domains(host: str, *supplied: str | None) -> None:
    """Every supplied scope must agree, including a mixed provider and message report."""
    if any(name is not None and name.lower().removesuffix(".") != host for name in supplied):
        raise TargetParseError("domain mismatch")


def read_email(
    domain: str | None, path: Path | BinaryIO, key_file: Path | None
) -> tuple[EmailDomainTarget, EmailReceipt]:
    """Apply one scope check to message, Google and delivery imports."""
    receipt = _read_receipt(path, key_file)
    return _target(receipt, domain), receipt
