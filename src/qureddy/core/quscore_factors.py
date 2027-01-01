# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Shared TLS factor weights and evidence attribution.

    One negotiated row → exchange, protocol and cipher factors → scoped assessment
    Endpoint records   → selected path, observed leaf and eligibility checks in quscore

One negotiation cannot establish an offered range, certificate result or clean sweep.
"""

from __future__ import annotations

from enum import StrEnum
from typing import TYPE_CHECKING

from pydantic import BaseModel

from qureddy.core._quscore_tables import (
    CIPHER_POINTS,
    CIPHER_STRONG_PATTERNS,
    GROUP_EXACT,
    LEGACY_PENALTIES_NEGOTIATED,
    LEGACY_PENALTIES_OFFERED,
    PQ_KEX_POINTS,
    PREFERRED_TLS13,
    PROTOCOL_POINTS,
    SCORED_TLS13,
    WEAK_CIPHER_PENALTIES_NEGOTIATED,
    WEAK_CIPHER_PENALTIES_OFFERED,
    compact_label,
)
from qureddy.core.algorithm_profile import classify_key_exchange
from qureddy.core.ciphers import weak_cipher_family
from qureddy.core.crypto_catalog.builtin import tls13_suite
from qureddy.core.protocol_identifiers import tls_group_name
from qureddy.core.tls_cipher_suites import cipher_suite_identity
from qureddy.core.vocabulary import ObservationType

if TYPE_CHECKING:
    from qureddy.core.models import Evidence


class ScoreCategory(StrEnum):
    """Independent scoring pillars."""

    SPF = "spf"
    DMARC = "dmarc"
    MTA_STS = "mta_sts"
    TLS_RPT = "tls_rpt"
    DANE = "dane"
    CAA = "caa"
    DNSSEC = "dnssec"
    PQ_KEX = "pq_kex"
    PROTOCOL = "protocol"
    CIPHER = "cipher"
    EXPOSURE = "exposure"
    SIGNATURE = "signature"
    DKIM = "dkim"
    PEER = "peer"
    PROVIDER = "provider"
    POLICY = "policy"
    DECLARATION = "declaration"
    TRANSPORT = "transport"
    HOST_KEY = "host_key"
    MAC = "mac"
    CERTIFICATE = "certificate"
    SUBJECT_KEY = "subject_key"
    ISSUER_SIGNATURE = "issuer_signature"
    KEY_USAGE = "key_usage"
    VALIDITY = "validity"


class ScoreFactor(BaseModel):
    """One contribution to the score."""

    category: ScoreCategory
    factor: str
    points: int
    source: str | None = None

    model_config = {"frozen": True}


def group_name(observed: object) -> str:
    """Resolve complete group labels while retaining unknown names for inventory."""
    name = str(observed or "").strip()
    return GROUP_EXACT.get(compact_label(name), name)


def exchange_factor(group: str, source: str | None) -> ScoreFactor | None:
    """Keep registered TLS groups observable even when the rubric assigns no weight."""
    registered = tls_group_name(group)
    if not registered and group.upper() not in GROUP_EXACT and not classify_key_exchange(group):
        return None
    name = group_name(registered or group)
    points = PQ_KEX_POINTS.get(name)
    if points is None and not registered:
        return None
    return ScoreFactor(
        category=ScoreCategory.PQ_KEX,
        factor=name if points is not None else f"{name} (unweighted)",
        points=points or 0,
        source=source,
    )


def protocol_weights(version: str, *, offered: bool = False) -> tuple[int, int]:
    """Keep the positive weight and any signed protocol penalty separately reviewable."""
    penalties = LEGACY_PENALTIES_OFFERED if offered else LEGACY_PENALTIES_NEGOTIATED
    return PROTOCOL_POINTS.get(version, 0), penalties.get(version, 0)


def eligible_tls13_suite(name: str | None) -> bool:
    """Keep inventory coverage independent of the approved scoring set."""
    suite = tls13_suite(name)
    return suite is not None and suite.id in SCORED_TLS13


def preferred_tls13_suite(name: str | None) -> bool:
    """Use the same preference for the grade ceiling and report highlight."""
    suite = tls13_suite(name)
    return suite is not None and suite.id == PREFERRED_TLS13


def _cipher_name(suite: str, *, require_identity: bool) -> str | None:
    """An imported label needs an exact registry match before it can earn credit."""
    if mapped := tls13_suite(suite):
        if mapped.id not in SCORED_TLS13:
            return None
        return mapped.aead.name if mapped.aead.name in CIPHER_POINTS else None
    if require_identity:
        name, identifiers = cipher_suite_identity(suite)
        if not identifiers:
            return None
        # IANA names disambiguate the same bulk cipher under different OpenSSL aliases.
        suite = name.replace("_", "-")
    upper = suite.upper()
    return next((name for token, name in CIPHER_STRONG_PATTERNS if token in upper), None)


def cipher_factor(
    suite: str, source: str | None, *, offered: bool = False, require_identity: bool = False
) -> ScoreFactor | None:
    """A recognized weakness takes precedence over any bulk cipher credit."""
    if family := weak_cipher_family(suite):
        penalties = WEAK_CIPHER_PENALTIES_OFFERED if offered else WEAK_CIPHER_PENALTIES_NEGOTIATED
        points = penalties.get(family, -10 if offered else -20)
    elif family := _cipher_name(suite, require_identity=require_identity):
        points = CIPHER_POINTS[family]
        if offered:
            points = int(points * 0.8)
    else:
        return None
    return ScoreFactor(category=ScoreCategory.CIPHER, factor=family, points=points, source=source)


def _negotiation_parameters(evidence: Evidence) -> tuple[str, str] | None:
    """Partial or failed handshakes cannot supply trusted negotiation parameters."""
    version, suite = evidence.protocol_version, evidence.cipher_suite
    if (
        evidence.protocol != "tls"
        or evidence.evidence_type != "tls.negotiation"
        or evidence.observation_type is not ObservationType.NEGOTIATED
        or evidence.failure_category is not None
        or not version
        or not suite
    ):
        return None
    return version, suite


def negotiated_factors(evidence: Evidence) -> tuple[ScoreFactor, ...]:
    """Attribute one session's factors to its own evidence, with no selection across rows."""
    parameters = _negotiation_parameters(evidence)
    if parameters is None:
        return ()
    return parameter_factors(evidence.id, *parameters, evidence.negotiated_group)


def parameter_factors(
    source: str,
    version: str | None,
    suite: str | None,
    group: str | None,
    *,
    offered: bool = False,
) -> tuple[ScoreFactor, ...]:
    """One weight table for a bound negotiation and explicitly partial email reports."""
    factors = []
    if not offered and group and (exchange := exchange_factor(group, source)):
        factors.append(exchange)
    version = version or ""
    points, penalty = protocol_weights(version, offered=offered)
    for label, weight in ((version, points), ("Legacy protocol penalty", penalty)):
        if weight:
            factors.append(
                ScoreFactor(
                    category=ScoreCategory.PROTOCOL, factor=label, points=weight, source=source
                )
            )
    if suite and (cipher := cipher_factor(suite, source, offered=offered, require_identity=True)):
        factors.append(cipher)
    return tuple(factors)
