# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""One bounded, unambiguous outer Content-Type -> declared MIME protection only.

application/pkcs7-mime -> S/MIME type or opaque CMS
multipart/signed or multipart/encrypted -> declared protocol
Other or malformed headers -> no declaration

No MIME body, key, certificate, signature or algorithm is inspected here.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from email.errors import MessageError
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from email.message import EmailMessage

    from qureddy.core.email_policy import ContentProtection

_MAX_FIELD_BYTES = 8192


def _cms(kind: str) -> ContentProtection:
    """RFC 8551 §3.2.2. The optional smime-type hints at the CMS payload."""
    if kind == "signed-data":
        return "smime_signed"
    if kind in {"enveloped-data", "authenveloped-data"}:
        return "smime_encrypted"
    return "smime_opaque"


def _multipart(media: str, params: Mapping[str, str]) -> ContentProtection | None:
    """RFC 1847 §§2.1-2.2 require a boundary, protocol and, for signatures, micalg."""
    if not params.get("boundary", "").strip():
        return None
    protocol = params.get("protocol", "").lower()
    if media == "multipart/encrypted":
        return "openpgp_encrypted" if protocol == "application/pgp-encrypted" else None
    if media != "multipart/signed":
        return None
    return _signed(protocol, params.get("micalg", "").lower())


def _signed(protocol: str, digest: str) -> ContentProtection | None:
    """A signed multipart requires both a protocol and a stated digest."""
    if not digest.strip():
        return None
    if protocol == "application/pkcs7-signature":
        return "smime_signed"
    # RFC 3156 §5 requires one pgp-prefixed hash symbol. This does not verify it.
    if protocol == "application/pgp-signature" and re.fullmatch("pgp-[a-z0-9-]+", digest):
        return "openpgp_signed"
    return None


def _bounded_content_type(message: EmailMessage) -> bool:
    """Avoid parsing duplicate or oversized untrusted MIME fields."""
    raw = [value for key, value in message.raw_items() if key.lower() == "content-type"]
    return (
        len(raw) == 1 and len(raw[0].encode("utf-8", errors="surrogateescape")) <= _MAX_FIELD_BYTES
    )


def assess_content(message: EmailMessage) -> ContentProtection | None:
    """Read only the outer media declaration. Ambiguous metadata conveys no assurance."""
    if not _bounded_content_type(message):
        return None
    try:
        field = message["Content-Type"]
        if field.defects:
            return None
        if field.content_type == "application/pkcs7-mime":
            return _cms(field.params.get("smime-type", "").lower())
        return _multipart(field.content_type, field.params)
    except MessageError, IndexError, RecursionError, ValueError, OverflowError:
        # Malformed optional MIME metadata cannot override independent DKIM evidence.
        return None
