# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""One bounded, unambiguous outer Content-Type -> declared MIME protection only.

application/pkcs7-mime -> S/MIME type or opaque CMS
multipart/signed -> declared protocol and any recognized deprecated digest
multipart/encrypted -> declared protocol
Other or malformed headers -> no declaration

No MIME body, key, certificate or signature is inspected here.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from email.errors import MessageError
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from email.message import EmailMessage

    from qureddy.core.email_policy import ContentProtection, DeclaredMIMEDigest

_MAX_FIELD_BYTES = 8192
type _Declaration = tuple[ContentProtection | None, DeclaredMIMEDigest | None]
_EMPTY: _Declaration = (None, None)


def _cms(kind: str) -> ContentProtection:
    """RFC 8551 §3.2.2. The optional smime-type hints at the CMS payload."""
    if kind == "signed-data":
        return "smime_signed"
    if kind in {"enveloped-data", "authenveloped-data"}:
        return "smime_encrypted"
    return "smime_opaque"


def _multipart(media: str, params: Mapping[str, str]) -> _Declaration:
    """RFC 1847 §§2.1-2.2 require a boundary, protocol and, for signatures, micalg."""
    if not params.get("boundary", "").strip():
        return _EMPTY
    protocol = params.get("protocol", "").lower()
    if media == "multipart/encrypted":
        return ("openpgp_encrypted", None) if protocol == "application/pgp-encrypted" else _EMPTY
    if media != "multipart/signed":
        return _EMPTY
    return _signed(protocol, params.get("micalg", "").lower())


def _legacy_digest(digest: str) -> DeclaredMIMEDigest | None:
    """RFC 8551 §3.5.3.2 allows comma-separated digest names, including historical MD5."""
    tokens = tuple(token.strip(" \t") for token in digest.split(","))
    if not all(re.fullmatch("[a-z0-9-]+", token) for token in tokens):
        return None
    if "md5" in tokens:
        return "MD5"
    return "SHA-1" if "sha-1" in tokens or "sha1" in tokens else None


def _signed(protocol: str, digest: str) -> _Declaration:
    """Retain normalized legacy digest declarations. The actual signature may differ."""
    if not digest.strip():
        return _EMPTY
    if protocol == "application/pkcs7-signature":
        return "smime_signed", _legacy_digest(digest)
    # RFC 3156 §5 requires one pgp-prefixed hash symbol.
    if protocol == "application/pgp-signature" and re.fullmatch("pgp-[a-z0-9-]+", digest):
        return "openpgp_signed", _legacy_digest(digest.removeprefix("pgp-"))
    return _EMPTY


def _bounded_content_type(message: EmailMessage) -> bool:
    """Avoid parsing duplicate or oversized untrusted MIME fields."""
    raw = [value for key, value in message.raw_items() if key.lower() == "content-type"]
    return (
        len(raw) == 1 and len(raw[0].encode("utf-8", errors="surrogateescape")) <= _MAX_FIELD_BYTES
    )


def assess_content(message: EmailMessage) -> _Declaration:
    """Read only the outer media declaration. Ambiguous metadata conveys no assurance."""
    if not _bounded_content_type(message):
        return _EMPTY
    try:
        field = message["Content-Type"]
        if field.defects:
            return _EMPTY
        if field.content_type == "application/pkcs7-mime":
            return _cms(field.params.get("smime-type", "").lower()), None
        return _multipart(field.content_type, field.params)
    except MessageError, IndexError, RecursionError, ValueError, OverflowError:
        # Malformed optional MIME metadata cannot override independent DKIM evidence.
        return _EMPTY
