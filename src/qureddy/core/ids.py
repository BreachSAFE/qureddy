# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Canonical scan and asset identity helpers.

    ScanTarget ──▶ canonical identity ──▶ stable asset digest
         │                    └─────────▶ readable bounded slug
         └────────────────────▶ run hint + high-entropy scan ID

Asset identity excludes execution state. Scan identity includes execution time
and a cryptographically random suffix. Evidence and finding identities remain
legacy in this change and move to this boundary under issue #1331.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from qureddy.core.models import ScanTarget

_ASSET_DIGEST_HEX_LEN = 20
_LEGACY_ID_HEX_LEN = 12
_SLUG_MAX_LENGTH = 48


def _slug(value: str) -> str:
    """Return a bounded, lowercase operator hint suitable for an identifier."""
    normalized = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")
    return (normalized or "target")[:_SLUG_MAX_LENGTH].rstrip("-")


def canonical_asset_identity(target: ScanTarget, *, protocol: str | None = None) -> str:
    """Serialize the logical target fields used for stable asset identity."""
    fields = {
        "scheme": target.scheme,
        "host": target.host.lower(),
        "port": target.port,
        "sni": target.sni.lower() if target.sni is not None else None,
        "subject": target.subject,
        "starttls_mode": target.starttls_mode.value if target.starttls_mode else None,
        "protocol": protocol or target.scheme,
    }
    return json.dumps(fields, sort_keys=True, separators=(",", ":"))


def asset_id(target: ScanTarget, *, protocol: str | None = None) -> str:
    """Return a stable, readable QuReddy asset ID for a logical target."""
    identity = canonical_asset_identity(target, protocol=protocol)
    digest = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:_ASSET_DIGEST_HEX_LEN]
    subject_hint = target.subject or target.host
    hint = f"{target.scheme}-{subject_hint}-{target.port}"
    return f"qr-asset-{_slug(hint)}-{digest}"


def scan_id(target: ScanTarget, *, scanner_name: str) -> str:
    """Return a run-unique ID with a bounded target hint and UTC timestamp."""
    timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    hint = _slug(f"{scanner_name}-{target.subject or target.host}-{target.port}")
    return f"qr-scan-{hint}-{timestamp}-{secrets.token_hex(10)}"


def new_id(prefix: str) -> str:
    """Return a legacy unique short ID for records not yet migrated (#1331).

    New asset and scan producers use :func:`asset_id` and :func:`scan_id`.
    """
    return f"{prefix}-{uuid.uuid4().hex[:_LEGACY_ID_HEX_LEN]}"
