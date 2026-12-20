# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Canonical finding-type identifiers shared by scanners and output adapters."""

from __future__ import annotations

FINDING_TYPE_PQ_SIGNATURE = "tls.cert.pq_signature"
FINDING_TYPE_CLASSICAL_SIGNATURE = "tls.cert.classical_signature"
FINDING_TYPE_WEAK_CERTIFICATE_SIGNATURE = "tls.cert.classical_signature_weak"
FINDING_TYPE_EXPIRED_CERTIFICATE = "tls.cert.expired"
FINDING_TYPE_NOT_YET_VALID_CERTIFICATE = "tls.cert.not_yet_valid"
FINDING_TYPE_MALFORMED_CERTIFICATE = "tls.cert.malformed"
FINDING_TYPE_WEAK_CERTIFICATE_KEY = "tls.cert.weak_key"
FINDING_TYPE_INVALID_ML_DSA_KEY_USAGE = "tls.cert.mldsa_invalid_key_usage"
FINDING_TYPE_UNSAFE_CA_CONSTRAINTS = "tls.cert.unsafe_ca_constraints"
FINDING_TYPE_CERTIFICATE_CHAIN_MISMATCH = "tls.cert.chain_mismatch"
FINDING_TYPE_CERTIFICATE_ROLE = "tls.cert.role"
FINDING_TYPE_LEGACY_PROTOCOL_OFFERED = "tls.legacy.protocol_offered"
FINDING_TYPE_LEGACY_PROTOCOL_NOT_OFFERED = "tls.legacy.protocol_not_offered"
FINDING_TYPE_CLASSICAL_PROTOCOL = "tls.kex.classical_protocol"
FINDING_TYPE_WEAK_TRANSPORT = "tls.transport.weak"
