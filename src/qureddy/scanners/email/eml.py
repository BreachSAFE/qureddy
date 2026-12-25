# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Original message bytes → declared DKIM metadata and optional key verification.

Only the From domain and sanitized outer header observations enter the receipt. A message cannot
vouch for its own Authentication-Results or Received fields (RFC 8601 §1.2).
"""

from __future__ import annotations

import base64
import hashlib
import re
from datetime import UTC, datetime
from email import policy
from email.errors import MessageError
from email.parser import HeaderParser
from typing import TYPE_CHECKING, Literal

import idna

from qureddy.core.email import DKIMSignature, EmailReceipt, MailDelivery
from qureddy.core.errors import TargetParseError
from qureddy.core.models import HOSTNAME_PATTERN
from qureddy.scanners.email.content import assess_content
from qureddy.scanners.email.message_format import MAX_HEADER_BYTES, format_observations
from qureddy.scanners.email.trace import received_protocols

if TYPE_CHECKING:
    from email.message import EmailMessage
    from pathlib import Path

    from qureddy.core.email_arc import ARCObservation
    from qureddy.core.email_policy import MessageFormatIssue
    from qureddy.scanners.email.profile import EmailProfile
    from qureddy.scanners.email.signing_dns import SigningDNS

type _Recovery = Literal["strict", "siblings", "report"]

_MAX_FROM_BYTES = 4096
_MAX_SIGNATURES = 32
_TAG = re.compile(r"[a-zA-Z][a-zA-Z0-9_]*")
_REQUIRED = frozenset(("v", "a", "b", "bh", "d", "s", "h"))


def dns_name(value: str | bytes) -> str:
    """RFC 8616 §§3, 5. Use A-labels for DNS and comparison, preserving the signed bytes."""
    name = value.decode("utf-8") if isinstance(value, bytes) else value
    ascii_name = idna.encode(name, strict=True).decode("ascii").lower()
    if not HOSTNAME_PATTERN.fullmatch(ascii_name):
        raise ValueError("invalid mail domain")
    return ascii_name


def message_author_domain(raw: bytes) -> str:
    """Check the actual author before using any selector from a collected message."""
    try:
        message, _ = _headers(_header_block(raw))
        return _author_domain(message)
    except (MessageError, IndexError, RecursionError, ValueError) as exc:
        raise TargetParseError("cannot establish a unique message author") from exc


def _header_values(message: EmailMessage, name: str) -> list[str]:
    """Keep repeated fields in wire order without decoding their structured contents."""
    return [value for key, value in message.raw_items() if key.lower() == name]


def _header_block(raw: bytes) -> bytes:
    """Bound header parsing separately and reject ambiguous From identities."""
    boundary = re.search(rb"\r?\n\r?\n", raw)
    end = boundary.end() if boundary else len(raw)
    if end > MAX_HEADER_BYTES:
        raise TargetParseError("invalid or unsupported message headers over 256 KiB")
    return raw[:end]


def _headers(block: bytes) -> tuple[EmailMessage, list[str]]:
    """Decode only the original header block, never a modified message."""
    if b"\x00" in block:
        raise TargetParseError("invalid or unsupported message headers containing NUL")
    # BytesHeaderParser treats UTF-8 octets as defects even with SMTPUTF8.
    # Decode only the bounded header view. Verification hashes the original message.
    headers = block.decode("utf-8", errors="surrogateescape")
    message = HeaderParser(policy=policy.SMTPUTF8).parsestr(headers)
    signatures = _header_values(message, "dkim-signature")
    if len(signatures) > _MAX_SIGNATURES:
        raise ValueError("too many DKIM signatures")
    return message, signatures


def _author_domain(message: EmailMessage) -> str:
    """Require one bounded From field before decoding its structured address."""
    authors = _header_values(message, "from")
    if (
        message.defects
        or len(authors) != 1
        or len(authors[0].encode("utf-8", errors="surrogateescape")) > _MAX_FROM_BYTES
    ):
        raise TargetParseError("invalid or unsupported message, expected one valid From header")
    author = message["From"]
    if author.defects or len(author.addresses) != 1:
        raise ValueError("expected one From mailbox")
    mailbox = author.addresses[0]
    if not mailbox.username or not mailbox.domain:
        raise ValueError("invalid From domain")
    return dns_name(mailbox.domain)


def _tags(value: str) -> dict[str, str]:
    """RFC 6376 §§3.2, 3.5. Reject duplicate tags, including unrecognized extensions."""
    unfolded = re.sub(r"\r?\n(?=[ \t])", "", value).strip(" \t")
    tags: dict[str, str] = {}
    for item in unfolded.removesuffix(";").split(";"):
        name, sep, data = item.partition("=")
        name = name.strip(" \t")
        if not sep or not _TAG.fullmatch(name) or name in tags:
            raise ValueError("invalid DKIM tag list")
        tags[name] = data.strip(" \t")
    if missing := sorted(_REQUIRED.difference(tags)):
        required = ", ".join(f"{key}=" for key in missing)
        raise TargetParseError(f"invalid or unsupported DKIM header, missing {required}")
    if tags["v"] != "1":
        raise ValueError("incomplete DKIM signature")
    return tags


def _decimal(value: str | None, limit: int) -> int | None:
    if value is None:
        return None
    if len(value) > limit or not value.isascii() or not value.isdecimal():
        raise ValueError("invalid numeric DKIM tag")
    return int(value)


def _timestamp(value: str | None) -> datetime | None:
    seconds = _decimal(value, 12)
    return datetime.fromtimestamp(seconds, UTC) if seconds is not None else None


def _decoded(value: str) -> bytes:
    """Folding is permitted inside b= and bh=. Neither value leaves this adapter."""
    return base64.b64decode(value.replace(" ", "").replace("\t", ""), validate=True)


def _signature_digest(tags: dict[str, str]) -> str:
    """Check the encoded fields before reducing the signature to its receipt fingerprint."""
    signature = _decoded(tags["b"])
    hash_size = 20 if tags["a"] == "rsa-sha1" else 32
    if not signature or len(_decoded(tags["bh"])) != hash_size:
        raise ValueError("invalid DKIM signature or digest encoding")
    return hashlib.sha256(signature).hexdigest()


def _signature(value: str, author: str, digest: str) -> DKIMSignature:
    """Represent a declared method without inferring a public key from signature size."""
    tags = _tags(value)
    signer = dns_name(tags["d"])
    signed_headers = [field.strip(" \t").lower() for field in tags["h"].split(":")]
    if "from" not in signed_headers:
        raise ValueError("expected a signing domain and From in h=")
    signature_digest = _signature_digest(tags)
    canonicalization = tags.get("c", "simple")
    if "/" not in canonicalization:
        canonicalization += "/simple"
    return DKIMSignature.model_validate(
        {
            "verified": None,
            "reason": "unchecked",
            "public_key": None,
            "domain": signer,
            "selector": dns_name(tags["s"]),
            "from_domain": author,
            "from_domain_match": author == signer,
            "signature_algorithm": tags["a"],
            "signed_headers": signed_headers,
            "canonicalization": canonicalization,
            "signed_at": _timestamp(tags.get("t")),
            "expires_at": _timestamp(tags.get("x")),
            "body_length_limit": _decimal(tags.get("l"), 76),
            "signature_sha256": signature_digest,
            "message_sha256": digest,
        }
    )


def _arc(
    raw: bytes, message: EmailMessage, profile: EmailProfile | SigningDNS | None
) -> ARCObservation | None:
    """Only inspect a chain when present. Its sealer cannot set the local verdict."""
    if not any(name.lower().startswith("arc-") for name in message):
        return None
    # The ARC adapter reuses this module's internationalized signing-name rules.
    from qureddy.scanners.email.arc import assess_arc, verify_arc  # noqa: PLC0415

    observation = assess_arc(message.raw_items())
    if observation is None:
        return None
    keys = profile.keys(observation.owners) if profile else {}
    return verify_arc(raw, observation, keys)


def _file_observation(raw: bytes, issue: MessageFormatIssue) -> EmailReceipt:
    """Bind malformed files to the original bytes, without fabricating an author or signature."""
    digest = hashlib.sha256(raw).hexdigest()
    return EmailReceipt(
        local=MailDelivery(run_id=digest[:32], message_sha256=digest, format_issues=(issue,))
    )


def _declared_signatures(
    fields: list[str], author: str, digest: str, *, recovery: _Recovery
) -> dict[int, DKIMSignature]:
    """Keep the original DKIM wire index even when one malformed sibling is skipped."""
    parsed: dict[int, DKIMSignature] = {}
    for index, field in enumerate(fields):
        try:
            parsed[index] = _signature(field, author, digest)
        except TargetParseError, ValueError, OverflowError, OSError:
            # A pipe must still reject a fully malformed signature set with the original
            # diagnostic. Mixed sets keep the valid signatures at their wire indices.
            if recovery == "strict" or (
                recovery == "siblings" and not parsed and index == len(fields) - 1
            ):
                raise
    return parsed


def _read_author(message: EmailMessage, raw: bytes, *, recover: bool) -> str | EmailReceipt:
    try:
        return _author_domain(message)
    except TargetParseError, ValueError, MessageError, IndexError, RecursionError:
        if not recover:
            raise
        return _file_observation(raw, "invalid_from" if "From" in message else "missing_from")


def parse_message(
    raw: bytes,
    *,
    key_file: Path | None = None,
    profile: EmailProfile | SigningDNS | None = None,
    recovery: _Recovery = "strict",
) -> EmailReceipt:
    """Preserve byte identity. Never downgrade an unreadable signature to unsigned."""
    try:
        block = _header_block(raw)
        recover = (
            recovery == "report" and key_file is None and not raw.lstrip().startswith((b"{", b"["))
        )
        if recover and b"\x00" in block:
            return _file_observation(raw, "nul_header")
        message, fields = _headers(block)
        author = _read_author(message, raw, recover=recover)
        if isinstance(author, EmailReceipt):
            return author
        digest = hashlib.sha256(raw).hexdigest()
        parsed = _declared_signatures(fields, author, digest, recovery=recovery)
        checked = _verify(raw, parsed, key_file, profile)
        issues = format_observations(raw)
        if len(parsed) != len(fields):
            issues += ("malformed_dkim",)
        return _original(message, digest, author, checked, issues, _arc(raw, message, profile))
    except (MessageError, IndexError, RecursionError, OverflowError, OSError, ValueError) as exc:
        raise TargetParseError(
            "invalid or unsupported email message, From mailbox or DKIM header"
        ) from exc


def _verify(
    raw: bytes,
    parsed: dict[int, DKIMSignature],
    key_file: Path | None,
    profile: EmailProfile | SigningDNS | None,
) -> tuple[DKIMSignature, ...]:
    """Keep signature verification bound to the original header index."""
    if key_file is None and profile is None:
        return tuple(parsed.values())
    from qureddy.scanners.email.verify import verify_message  # noqa: PLC0415

    return verify_message(raw, parsed, key_file, profile)


def _original(
    message: EmailMessage,
    digest: str,
    author: str,
    signatures: tuple[DKIMSignature, ...],
    issues: tuple[MessageFormatIssue, ...],
    arc: ARCObservation | None,
) -> EmailReceipt:
    protection, mime_digest = assess_content(message)
    return EmailReceipt(
        local=MailDelivery(
            run_id=digest[:32],
            author_domain=author,
            message_sha256=digest,
            dkim=None if "malformed_dkim" in issues and not signatures else signatures,
            format_issues=issues,
            arc=arc,
            received_protocols=received_protocols(_header_values(message, "received")),
            content_protection=protection,
            declared_mime_digest=mime_digest,
        )
    )
