# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""One ordered traversal of validated certificate evidence supplies both sidecars."""

from __future__ import annotations

import csv
import io
from typing import TYPE_CHECKING

from qureddy.output.index import in_wire_order

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult

_PEM = "certificate.pem"
_CSV = "evidence.csv"
CERTIFICATE_FILES = (_PEM, _CSV)

_COLUMNS = (
    "scan_id",
    "asset_id",
    "evidence_id",
    "source_id",
    "wire_index",
    "sha256_fingerprint",
    "public_key_sha256",
    "authority_key_identifier",
    "certificate_pem",
)


def certificate_artifacts(result: ScanResult) -> dict[str, str]:
    """Preserve each public occurrence, even when several share the same fingerprint."""
    pem = io.StringIO()
    stream = io.StringIO(newline="")
    writer = csv.writer(stream, quoting=csv.QUOTE_ALL)
    writer.writerow(_COLUMNS)
    for item in in_wire_order(result).evidence:
        cert = item.certificate
        if cert and cert.pem:
            pem.write(cert.pem + "\n")
            writer.writerow(
                (
                    result.scan.scan_id,
                    item.asset_id,
                    item.id,
                    cert.source_id,
                    cert.chain.wire_index if cert.chain else None,
                    cert.sha256_fingerprint,
                    cert.public_key_sha256,
                    cert.authority_key_identifier,
                    cert.pem,
                )
            )
    if not pem.tell():
        return {}
    return {_PEM: pem.getvalue(), _CSV: stream.getvalue()}
