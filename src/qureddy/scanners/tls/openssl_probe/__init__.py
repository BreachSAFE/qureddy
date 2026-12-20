# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Public OpenSSL capability and TLS-probe API."""

from __future__ import annotations

from qureddy.scanners.tls._classify import classify_failure as _classify_failure
from qureddy.scanners.tls.openssl_probe._constants import (
    CLASSICAL_GROUP,
    DEFAULT_TIMEOUT_SECONDS,
    EXCERPT_LIMIT,
    HYBRID_GROUP,
    HYBRID_GROUPS,
    MIN_OPENSSL_VERSION,
    PURE_PQ_GROUPS,
    TLS13_CIPHERSUITES,
)
from qureddy.scanners.tls.openssl_probe.capability import (
    probe_capability,
    raise_if_unusable,
    resolve_openssl_path,
)
from qureddy.scanners.tls.openssl_probe.probe import (
    run_cipher_suite_probe,
    run_classical_probe,
    run_group_probe,
    run_hybrid_probe,
)

__all__ = [
    "CLASSICAL_GROUP",
    "DEFAULT_TIMEOUT_SECONDS",
    "EXCERPT_LIMIT",
    "HYBRID_GROUP",
    "HYBRID_GROUPS",
    "MIN_OPENSSL_VERSION",
    "PURE_PQ_GROUPS",
    "TLS13_CIPHERSUITES",
    "_classify_failure",
    "probe_capability",
    "raise_if_unusable",
    "resolve_openssl_path",
    "run_cipher_suite_probe",
    "run_classical_probe",
    "run_group_probe",
    "run_hybrid_probe",
]
