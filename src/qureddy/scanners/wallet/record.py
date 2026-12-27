# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""The evidence and finding accumulator every wallet recorder writes through.

    Lane + source + observed ledger value → Evidence → shared links and confidence → Finding

One place builds an `Evidence` and its `Finding` together, so a recorder names
a lane and a source expression (C1) and cannot emit one without the other.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.ids import new_id
from qureddy.core.models import Evidence, Finding
from qureddy.core.vocabulary import (
    WALLET_SIGNATURE_EVIDENCE,
    Confidence,
    ObservationType,
    Readiness,
    Severity,
)
from qureddy.scanners.common.metadata import finding_evidence_fields

if TYPE_CHECKING:  # pragma: no cover - typing only
    from qureddy.core.models import Asset

#: secp256k1 meets no NIST post-quantum category, so Shor recovers the key outright.
NIST_LEVEL_SECP256K1 = 0
CURVE = "secp256k1"
PRIMITIVE = "signature"
KEY_SIZE_BITS = 256
NOT_TESTED = "not tested"
DEFAULT_TIMEOUT_SECONDS = 12


def _note(lane: str, source: str, value: str | None = None) -> tuple[str, ...]:
    """C1: retain the source and any exact measurement before display rounding."""
    notes = (f"lane={lane}", f"source={source}")
    if value is not None:
        return (*notes, f"value={value}")
    return notes


class Builder:
    """Accumulates evidence and findings for one scan, keeping ids consistent."""

    def __init__(
        self, asset: Asset, protocol: str, *, timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS
    ) -> None:
        """Keep the scan's per-probe timeout with its asset and evidence."""
        self.asset = asset
        self.protocol = protocol
        self.timeout_seconds = timeout_seconds
        self.evidence: list[Evidence] = []
        self.findings: list[Finding] = []

    def record(
        self,
        name: str,
        value: str,
        *,
        lane: str,
        source: str,
        observation: ObservationType,
        evidence_value: str | None = None,
        signature_algorithm: str | None = None,
        negotiated_group: str | None = None,
        public_key: str | None = None,
        public_key_format: str | None = None,
        severity: Severity = Severity.INFO,
        readiness: Readiness = Readiness.NOT_APPLICABLE,
        confidence: Confidence = Confidence.HIGH,
        description: str = "",
    ) -> None:
        """Add one observation and the finding that reports it."""
        # Chain values are exact. Public keys already have their own field.
        if lane == "chain" and public_key is None and evidence_value is None:
            evidence_value = value
        observed = observation is ObservationType.OBSERVED
        item = Evidence(
            id=new_id("evidence"),
            asset_id=self.asset.id,
            evidence_type=WALLET_SIGNATURE_EVIDENCE if signature_algorithm else name,
            observation_type=observation,
            negotiated_group=negotiated_group,
            public_key=public_key,
            public_key_format=public_key_format,
            source=lane,
            protocol=self.protocol,
            algorithm=signature_algorithm,
            primitive=PRIMITIVE if signature_algorithm else None,
            nist_quantum_security_level=NIST_LEVEL_SECP256K1 if signature_algorithm else None,
            confidence=confidence,
            notes=_note(lane, source, evidence_value if observed else None),
        )
        self.evidence.append(item)
        self.findings.append(
            self._finding(
                item,
                name,
                value,
                source=source,
                severity=severity,
                readiness=readiness,
                description=description,
            )
        )

    @staticmethod
    def _finding(
        evidence: Evidence,
        name: str,
        value: str,
        *,
        source: str,
        severity: Severity,
        readiness: Readiness,
        description: str,
    ) -> Finding:
        """The finding that reports one observation, C1 source line included."""
        return Finding(
            id=new_id("finding"),
            **finding_evidence_fields(evidence.asset_id, (evidence,)),
            rule_id=f"wallet.{name}",
            finding_type=name,
            title=f"{name}: {value}",
            description=description
            or f"{value}. Read by the {evidence.source} lane from {source}.",
            severity=severity,
            readiness=readiness,
            protocol=evidence.protocol,
            algorithm=evidence.algorithm,
            primitive=evidence.primitive,
            nist_quantum_security_level=evidence.nist_quantum_security_level,
        )

    def not_tested(self, name: str, reason: str, *, lane: str) -> None:
        """C3: record what a lane did not measure, in place of a default."""
        self.record(
            name,
            NOT_TESTED,
            lane=lane,
            source=reason,
            observation=ObservationType.NOT_TESTABLE,
            confidence=Confidence.LOW,
            description=f"{NOT_TESTED}. {reason}",
        )
