# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""OpenSSL release windows and inventory constants.

Build pin -> reviewed LTS floor -> local runtime check
Supported newer releases -> capability check with a confidence note
"""

from __future__ import annotations

from packaging.version import Version

DEFAULT_TIMEOUT_SECONDS = 30
PINNED_OPENSSL_VERSION = Version("3.5.8")
MIN_OPENSSL_VERSION = PINNED_OPENSSL_VERSION
OPENSSL_LTS_LABEL = f"{MIN_OPENSSL_VERSION.major}.{MIN_OPENSSL_VERSION.minor}"
OPENSSL_LTS_FORMULA = f"openssl@{OPENSSL_LTS_LABEL}"

# Exclusive ceilings keep the reviewed LTS line separate from newer supported
# releases. Recheck https://openssl-library.org/source/ before extending either
# window. The December 2026 list excludes 3.6 and covers 4.0 and 4.1.
OPENSSL_REVIEWED_UPPER_BOUND = Version("3.6.0")
# The first 4.x release with recorded compatibility evidence is 4.0.1 (#939).
OPENSSL_COMPATIBLE_MIN = Version("4.0.1")
OPENSSL_COMPATIBLE_UPPER_BOUND = Version("4.2.0")
SUPPORTED_OPENSSL_RELEASES = (
    f"stable OpenSSL {OPENSSL_LTS_LABEL}.x LTS (minimum {MIN_OPENSSL_VERSION}) "
    f"or stable OpenSSL >= {OPENSSL_COMPATIBLE_MIN} and < {OPENSSL_COMPATIBLE_UPPER_BOUND}"
)

HYBRID_GROUP = "X25519MLKEM768"
# #337: the standardized PQ hybrid TLS groups (draft-ietf-tls-ecdhe-mlkem / RFC 9370 era),
# supported by OpenSSL 3.5 LTS. HYBRID_GROUP (first) stays the primary readiness
# probe; the rest are supplementary coverage probes so a server that supports only a
# non-default hybrid is still detected. Order = primary first.
HYBRID_GROUPS = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")
# OpenSSL 3.5 supports these pure ML-KEM TLS groups independently of the hybrid groups.
# Force each one so server preference cannot hide support for another parameter set (#521).
PURE_PQ_GROUPS = ("MLKEM512", "MLKEM768", "MLKEM1024")
CLASSICAL_GROUP = "X25519"
# OpenSSL 3.5's TLS 1.3 suite surface is deliberately bounded to the three
# standard suites exposed by the pinned runtime. The order is stable and is
# not combined with the independent TLS-group axis (#599/#600).
TLS13_CIPHERSUITES = (
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_AES_128_GCM_SHA256",
)
ENV_OVERRIDE = "QUREDDY_OPENSSL"
LEGACY_ENV_OVERRIDE = "QUREDDY_LEGACY_OPENSSL"
EXCERPT_LIMIT = 4096
