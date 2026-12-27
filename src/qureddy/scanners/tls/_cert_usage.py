# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Presented or offline PEM -> subject key constraints -> evidence-linked usage finding."""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.certificate_usage import usage_assessment
from qureddy.core.vocabulary import Readiness, Severity
from qureddy.scanners.tls._cert_finding_builders import copy_finding, finding_seed, subject_finding

if TYPE_CHECKING:
    from qureddy.core.models import Asset, Evidence, Finding


def usage_finding(asset: Asset, row: Evidence) -> Finding | None:
    """Attribute an incompatible use to the subject key, independently of its signer."""
    observed = row.certificate
    if observed is None:
        return None
    purpose, state, detail = usage_assessment(observed)
    if state != "fail":
        return None
    finding = copy_finding(
        finding_seed(asset, row, row.certificate),
        rule_id="cert.key_usage.incompatible",
        finding_type="cert.key_usage.incompatible",
        title="Incompatible certificate key usage",
        description=f"{purpose}. {detail}",
        severity=Severity.HIGH,
        readiness=Readiness.CLASSICALLY_WEAK,
    )
    return subject_finding(finding, observed).model_copy(
        update={
            "protocol": row.protocol,
            "remediation": "Reissue the certificate with uses compatible with its subject key and role.",
        }
    )
