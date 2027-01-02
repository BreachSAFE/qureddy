# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Wire-ordered certificate evidence → matching PEM blocks and CSV rows."""

from __future__ import annotations

import csv
import io
from typing import TYPE_CHECKING

from qureddy.output.index import in_wire_order

if TYPE_CHECKING:
    from qureddy.core.certificate import CertificateDetails
    from qureddy.core.models import Evidence, ScanResult

_PEM = "certificates.pem"
_CSV = "certificates.csv"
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


def _certificate_row(
    scan_id: str, item: Evidence, cert: CertificateDetails
) -> tuple[str | int | None, ...]:
    """Keep CSV column order aligned with the occurrence and its wire position."""
    return (
        scan_id,
        item.asset_id,
        item.id,
        cert.source_id,
        cert.chain.wire_index if cert.chain else None,
        cert.sha256_fingerprint,
        cert.public_key_sha256,
        cert.authority_key_identifier,
        cert.pem,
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
            writer.writerow(_certificate_row(result.scan.scan_id, item, cert))
    if not pem.tell():
        return {}
    return {_PEM: pem.getvalue(), _CSV: stream.getvalue()}
