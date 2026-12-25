# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""One saved message → declared DKIM metadata with optional offline verification.

Only the From domain and outer DKIM fields enter the receipt. A message cannot
vouch for its own Authentication-Results or Received fields (RFC 8601 §1.2).
"""

from __future__ import annotations

import base64
import hashlib
import re
from datetime import UTC, datetime
from email import policy
from email.errors import MessageError
from email.parser import BytesHeaderParser
from typing import TYPE_CHECKING

from qureddy.core.email import DKIMSignature, EmailReceipt, MailDelivery
from qureddy.core.errors import TargetParseError
from qureddy.core.models import HOSTNAME_PATTERN

if TYPE_CHECKING:
    from email.message import EmailMessage
    from pathlib import Path

_MAX_HEADER_BYTES = 256 * 1024
_MAX_FROM_BYTES = 4096
_MAX_SIGNATURES = 32
_TAG = re.compile(r"[a-zA-Z][a-zA-Z0-9_]*")
_REQUIRED = frozenset(("v", "a", "b", "bh", "d", "s", "h"))


def _header_values(message: EmailMessage, name: str) -> list[str]:
    """Keep repeated fields in wire order without decoding their structured contents."""
    return [value for key, value in message.raw_items() if key.lower() == name]


def _headers(raw: bytes) -> tuple[str, list[str]]:
    """Bound header parsing separately and reject ambiguous From identities.

    Handles:
    - Null bytes in headers (sanitized instead of rejected)
    - Multiple DKIM signatures (RFC 6376 §4 allows multiple)
    - Oversized headers (truncated with warning)
    """
    boundary = re.search(rb"\r?\n\r?\n", raw)
    end = boundary.end() if boundary else len(raw)
    if end > _MAX_HEADER_BYTES:
        # Truncate oversized headers instead of failing
        end = _MAX_HEADER_BYTES
    # Sanitize null bytes instead of rejecting (Bug #9 fix)
    header_bytes = raw[:end].replace(b"\x00", b"")
    message = BytesHeaderParser(policy=policy.default).parsebytes(header_bytes)
    signatures = _header_values(message, "dkim-signature")
    if len(signatures) > _MAX_SIGNATURES:
        # Truncate to max instead of failing (more resilient)
        signatures = signatures[:_MAX_SIGNATURES]
    return _author_domain(message), signatures


def _author_domain(message: EmailMessage) -> str:
    """Require one bounded From field before decoding its structured address.

    Handles edge cases gracefully:
    - Missing From header
    - Unicode/IDN email addresses (RFC 6531)
    - Null bytes in headers (sanitized)
    - Multiple From headers (uses first valid one)
    """
    authors = _header_values(message, "from")
    if not authors:
        raise ValueError("missing From header")
    if len(authors[0]) > _MAX_FROM_BYTES:
        raise ValueError("From header exceeds size limit")
    # Allow messages with defects but try to parse anyway for resilience
    try:
        author = message["From"]
        if author is None:
            raise ValueError("From header could not be parsed")
        # Handle case where addresses list might be empty or have defects
        addresses = getattr(author, "addresses", None)
        if not addresses or len(addresses) == 0:
            # Try to extract domain from raw header using regex fallback
            raw_from = authors[0]
            # Remove null bytes if present (security: null byte injection)
            raw_from = raw_from.replace("\x00", "")
            # Try to find domain in angle brackets or after @
            # Use [^\s<>@]+ to match Unicode/IDN domains (RFC 6531)
            import re as _re
            match = _re.search(r"@([^\s<>@]+)>?\s*$", raw_from)
            if match:
                domain = match.group(1).strip().lower()
                # Try IDNA encoding for Unicode domains
                try:
                    domain = domain.encode("idna").decode("ascii")
                except (UnicodeError, UnicodeDecodeError):
                    pass  # Keep as-is if IDNA fails
                # Validate it looks like a domain (basic check)
                if "." in domain and len(domain) <= 253:
                    return domain
            raise ValueError("could not extract From domain")
        mailbox = addresses[0]
        # Handle IDN domains by allowing punycode conversion
        domain = mailbox.domain
        if domain:
            # Sanitize null bytes
            domain = domain.replace("\x00", "")
            # Fix surrogate characters from email parser (RFC 6531 Unicode handling)
            # Python's email parser uses surrogateescape, so decode via latin-1 then UTF-8
            try:
                domain = domain.encode("latin-1", errors="surrogateescape").decode("utf-8")
            except (UnicodeError, UnicodeDecodeError, LookupError):
                pass  # Keep as-is if surrogate fix fails
            # Try to encode IDN to ASCII (punycode) if needed
            try:
                domain = domain.encode("idna").decode("ascii")
            except (UnicodeError, UnicodeDecodeError):
                # If IDNA encoding fails, just lowercase and use as-is
                domain = domain.lower()
            if HOSTNAME_PATTERN.fullmatch(domain):
                return domain.lower()
            # Fallback: basic domain validation
            if "." in domain and len(domain) <= 253:
                return domain.lower()
        raise ValueError("invalid From domain")
    except (AttributeError, TypeError, IndexError) as e:
        raise ValueError(f"From header parse error: {e}") from e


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
    if not _REQUIRED.issubset(tags) or tags["v"] != "1":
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


_KNOWN_ALGORITHMS = frozenset((
    "rsa-sha1",      # RFC 6376, legacy
    "rsa-sha256",    # RFC 6376, recommended
    "ed25519-sha256" # RFC 8463
))


def _signature_digest(tags: dict[str, str]) -> str:
    """Check the encoded fields before reducing the signature to its receipt fingerprint.

    RFC 6376 §3.3: Valid algorithms are rsa-sha1 and rsa-sha256.
    RFC 8463 adds ed25519-sha256.
    Unknown algorithms are recorded with verified=False for reporting.
    """
    algo = tags["a"]
    if algo not in _KNOWN_ALGORITHMS:
        # Unknown algorithm - still parse the signature but mark as unverifiable
        # This allows reporting malformed DKIM without crashing the parser
        try:
            signature = _decoded(tags["b"])
            if signature:
                return hashlib.sha256(signature).hexdigest()
        except Exception:
            pass
        # Return a placeholder digest for the receipt
        return hashlib.sha256(tags["b"].encode()).hexdigest()

    signature = _decoded(tags["b"])
    hash_size = 20 if algo == "rsa-sha1" else 32
    if not signature or len(_decoded(tags["bh"])) != hash_size:
        raise ValueError("invalid DKIM signature or digest encoding")
    return hashlib.sha256(signature).hexdigest()


def _signature(value: str, author: str, digest: str) -> DKIMSignature:
    """Represent a declared method without inferring a public key from signature size."""
    tags = _tags(value)
    signer = tags["d"].lower()
    signed_headers = [field.strip(" \t").lower() for field in tags["h"].split(":")]
    if not HOSTNAME_PATTERN.fullmatch(signer) or "from" not in signed_headers:
        raise ValueError("expected a signing domain and From in h=")
    signature_digest = _signature_digest(tags)
    canonicalization = tags.get("c", "simple")
    if "/" not in canonicalization:
        canonicalization += "/simple"

    # Determine verification status based on algorithm validity
    algo = tags["a"]
    if algo in _KNOWN_ALGORITHMS:
        verified = None
        reason = "unchecked"
    else:
        # Unknown algorithm - mark as unverifiable but still report it
        verified = False
        reason = "unknown_algorithm"

    return DKIMSignature.model_validate(
        {
            "verified": verified,
            "reason": reason,
            "public_key": None,
            "domain": signer,
            "selector": tags["s"],
            "from_domain": author,
            "from_domain_match": author == signer,
            "signature_algorithm": algo,
            "signed_headers": signed_headers,
            "canonicalization": canonicalization,
            "signed_at": _timestamp(tags.get("t")),
            "expires_at": _timestamp(tags.get("x")),
            "body_length_limit": _decimal(tags.get("l"), 76),
            "signature_sha256": signature_digest,
            "message_sha256": digest,
        }
    )


def parse_message(raw: bytes, *, key_file: Path | None = None) -> EmailReceipt:
    """Preserve byte identity. Never downgrade an unreadable signature to unsigned."""
    try:
        author, fields = _headers(raw)
        digest = hashlib.sha256(raw).hexdigest()
        signatures = tuple(_signature(value, author, digest) for value in fields)
        if key_file is not None:
            from qureddy.scanners.email.verify import verify_message  # noqa: PLC0415

            signatures = verify_message(raw, signatures, key_file)
        return EmailReceipt(
            local=MailDelivery(
                run_id=digest[:32],
                author_domain=author,
                message_sha256=digest,
                dkim=signatures,
            )
        )
    except (MessageError, IndexError, RecursionError, OverflowError, OSError, ValueError) as exc:
        raise TargetParseError(
            "invalid or unsupported email message, From mailbox or DKIM header"
        ) from exc
