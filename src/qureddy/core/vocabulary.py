# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Collector observations and failures → typed model values → policy and reports."""

from __future__ import annotations

from enum import Enum
from types import MappingProxyType

# One ordered vocabulary for the legacy sweep and the assessment it supports.
DEPRECATED_TLS_VERSIONS = MappingProxyType({"TLSv1": "TLS 1.0", "TLSv1.1": "TLS 1.1"})


class ObservationType(str, Enum):
    """Describe how a piece of evidence was obtained."""

    NEGOTIATED = "negotiated"
    OFFERED = "offered"
    OBSERVED = "observed"
    INFERRED = "inferred"
    NOT_OFFERED = "not_offered"
    NOT_TESTABLE = "not_testable"
    NO_RESPONSE = "no_response"


class CoverageState(str, Enum):
    """Describe how completely one collector lane was exercised."""

    COMPLETE = "complete"
    PARTIAL = "partial"
    FAILED = "failed"
    NOT_RUN = "not_run"


class CryptoClassificationStatus(str, Enum):
    """State of the metadata classification for one observed crypto value."""

    CLASSIFIED = "classified"
    UNCLASSIFIED = "unclassified"
    NOT_APPLICABLE_COMPOSITE = "not_applicable_composite"
    NOT_OBSERVED = "not_observed"


class Severity(str, Enum):
    """Define CycloneDX-aligned finding severity."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Readiness(str, Enum):
    """Define the quantum-safe readiness verdict for a scanned asset."""

    QUANTUM_VULNERABLE = "quantum_vulnerable"
    CLASSICALLY_WEAK = "classically_weak"
    TRANSITIONAL_HYBRID = "transitional_hybrid"
    QUANTUM_SAFE = "quantum_safe"
    UNKNOWN = "unknown"
    NOT_APPLICABLE = "not_applicable"


class PqcSupport(str, Enum):
    """Define observed PQ key-exchange capability independently of posture."""

    HYBRID_OBSERVED = "hybrid_observed"
    PURE_PQ_OBSERVED = "pure_pq_observed"
    CLASSICAL_ONLY_OBSERVED = "classical_only_observed"
    UNKNOWN = "unknown"
    NOT_TESTABLE = "not_testable"


class AxisStatus(str, Enum):
    """Define the stable status vocabulary for a posture axis."""

    HYBRID = "hybrid"
    PURE_PQ = "pure_pq"
    CLASSICAL = "classical"
    ACCEPTABLE = "acceptable"
    ACTION_NEEDED = "action_needed"
    UNKNOWN = "unknown"
    NOT_TESTABLE = "not_testable"
    NOT_APPLICABLE = "not_applicable"


class HndlExposure(str, Enum):
    """Define HNDL exposure independently of present-day hygiene."""

    PROTECTED = "protected"
    PROTECTED_DEFEASIBLE = "protected_defeasible"
    AT_RISK = "at_risk"
    UNKNOWN = "unknown"


class HygieneStatus(str, Enum):
    """Define present-day protocol and primitive hygiene."""

    OK = "ok"
    ACTION_NEEDED = "action_needed"
    WEAK = "weak"
    UNKNOWN = "unknown"


class Confidence(str, Enum):
    """Define confidence levels for a finding's evidence chain."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class ProbeRole(str, Enum):
    """Distinguish the purpose served by a TLS key-exchange probe."""

    HYBRID_READINESS = "hybrid_readiness"
    CLASSICAL_CONTROL = "classical_control"
    HYBRID_COVERAGE = "hybrid_coverage"
    PURE_PQ_COVERAGE = "pure_pq_coverage"
    CIPHERSUITE_COVERAGE = "ciphersuite_coverage"


class IkeExchangeMode(str, Enum):
    """IKE exchange mode reported by the bounded collector."""

    IKEV1_MAIN = "ikev1_main"
    IKEV1_AGGRESSIVE = "ikev1_aggressive"
    IKEV2 = "ikev2"


class IkeTransport(str, Enum):
    """Wire transport used for one IKE probe."""

    UDP = "udp"
    NAT_T = "nat_t"


class IkeProbeState(str, Enum):
    """Canonical IKE probe state, distinct from parser implementation names."""

    NEGOTIATED = "negotiated"
    OFFERED = "offered"
    NOT_OFFERED = "not_offered"
    NOT_TESTABLE = "not_testable"
    FAILED = "failed"


class StartTLSMode(str, Enum):
    """Application protocol used to upgrade a connection to TLS."""

    SMTP = "smtp"
    POP3 = "pop3"
    IMAP = "imap"
    FTP = "ftp"
    XMPP = "xmpp"
    XMPP_SERVER = "xmpp-server"
    TELNET = "telnet"
    IRC = "irc"
    MYSQL = "mysql"
    POSTGRES = "postgres"
    LMTP = "lmtp"
    NNTP = "nntp"
    SIEVE = "sieve"
    LDAP = "ldap"


class FailureCategory(str, Enum):
    """Define typed reasons a scan or probe did not complete cleanly."""

    LOCAL_OPENSSL_MISSING = "local_openssl_missing"
    LOCAL_OPENSSL_BROKEN = "local_openssl_broken"
    LOCAL_OPENSSL_VERSION_UNREADABLE = "local_openssl_version_unreadable"
    LOCAL_OPENSSL_IS_LIBRESSL = "local_openssl_is_libressl"
    LOCAL_OPENSSL_TOO_OLD = "local_openssl_too_old"
    LOCAL_OPENSSL_VERSION_MISMATCH = "local_openssl_version_mismatch"
    LOCAL_OPENSSL_LACKS_CIPHERSUITE = "local_openssl_lacks_ciphersuite"
    LOCAL_OPENSSL_LACKS_GROUP = "local_openssl_lacks_group"
    LOCAL_IKE_SCAN_MISSING = "local_ike_scan_missing"
    LOCAL_IKE_SCAN_BROKEN = "local_ike_scan_broken"
    TARGET_SCAN_FAILED = "target_scan_failed"
    TARGET_CONNECT_FAILED = "target_connect_failed"
    TLS_CERTIFICATE_VERIFICATION_FAILED = "tls_certificate_verification_failed"
    TLS_HANDSHAKE_FAILED = "tls_handshake_failed"
    SMTP_STARTTLS_NOT_ADVERTISED = "smtp_starttls_not_advertised"
    SMTP_PROTOCOL_FAILED = "smtp_protocol_failed"
    SNI_REQUIRED_OR_WRONG = "sni_required_or_wrong"
    MIDDLEBOX_OR_MTU_FAILURE = "middlebox_or_mtu_failure"
    PARSE_NO_GROUP = "parse_no_group"
    PARSE_AMBIGUOUS = "parse_ambiguous"
    UNEXPECTED_GROUP = "unexpected_group"
    IKE_PROBE_TIMEOUT = "ike_probe_timeout"
    IKE_TARGET_NO_RESPONSE = "ike_target_no_response"
    IKE_OUTPUT_LIMIT = "ike_output_limit"
    IKE_OUTPUT_MALFORMED = "ike_output_malformed"


# One owner for the operator-environment categories used by policy and renderers.
LOCAL_CAPABILITY_CATEGORIES: frozenset[FailureCategory] = frozenset(
    {
        FailureCategory.LOCAL_OPENSSL_MISSING,
        FailureCategory.LOCAL_OPENSSL_BROKEN,
        FailureCategory.LOCAL_OPENSSL_VERSION_UNREADABLE,
        FailureCategory.LOCAL_OPENSSL_IS_LIBRESSL,
        FailureCategory.LOCAL_OPENSSL_TOO_OLD,
        FailureCategory.LOCAL_OPENSSL_VERSION_MISMATCH,
        FailureCategory.LOCAL_OPENSSL_LACKS_GROUP,
        FailureCategory.LOCAL_OPENSSL_LACKS_CIPHERSUITE,
        FailureCategory.LOCAL_IKE_SCAN_MISSING,
        FailureCategory.LOCAL_IKE_SCAN_BROKEN,
    }
)


class OutputFormat(str, Enum):
    """Define CLI output format choices."""

    RICH = "rich"
    RICH4 = "rich4"
    JSON = "json"
    CBOM = "cbom"
    JSONL = "jsonl"
    NUCLEI = "nuclei"
    MARKDOWN = "markdown"
    PDF = "pdf"
    HTML = "html"
    CSV = "csv"
    SARIF = "sarif"
    OCSF = "ocsf"


#: Evidence type the wallet scanner records for an account's signing algorithm.
#: Named here because two layers read it: `scanners/wallet` writes it, and
#: `output/cbom_wallet` selects on it, and `scanners` may not import `output`.
WALLET_SIGNATURE_EVIDENCE = "wallet.signature"

#: Schemes whose protocol performs no key exchange, so the PQC axis reads the
#: signing algorithm instead. A chain account authenticates a spend with a
#: signature and negotiates nothing, so a key-exchange axis has no input and
#: falls to UNKNOWN, which renders as "could not be confirmed" when the
#: algorithm was read. `posture._hndl_exposure` already carries the matching
#: precedent for `ike`.
SIGNATURE_ONLY_PROTOCOLS = frozenset({"btc", "eth", "ltc"})
