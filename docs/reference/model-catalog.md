<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Model catalog

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Reference](README.md)

Use the [enum table](#enum-values) to translate a saved JSON value into
its Python name. The [class index](#classes-and-annotated-fields) links
each type to its source and lists the other types its fields reference.

## Contents

1. [Enum values](#enum-values)
2. [Classes and annotated fields](#classes-and-annotated-fields)
3. [Regenerate the catalog](#regenerate-the-catalog)

## Enum values

Match JSON strings to the serialized values in the right column. For
example, a reported `"not_testable"` maps to `AxisStatus.NOT_TESTABLE`.

<details>
<summary>Look up every enum by module, Python member and serialized value</summary>

<!-- BEGIN GENERATED: enum-table -->
| Enum | Module | Members and serialized values |
|---|---|---|
| `AxisStatus` | `core.vocabulary` | `HYBRID = "hybrid"`, `PURE_PQ = "pure_pq"`, `CLASSICAL = "classical"`, `ACCEPTABLE = "acceptable"`, `ACTION_NEEDED = "action_needed"`, `UNKNOWN = "unknown"`, `NOT_TESTABLE = "not_testable"`, `NOT_APPLICABLE = "not_applicable"` |
| `Capability` | `core.contracts` | `TLS_ENDPOINT = "tls.endpoint"`, `SSH_ENDPOINT = "ssh.endpoint"`, `SSH_PUBLIC_KEY = "ssh.public_key"`, `SSH_CONFIG = "ssh.config"`, `X509_CERTIFICATE = "x509.certificate"`, `IKE_ENDPOINT = "ike.endpoint"`, `CONTAINER_IMAGE = "container.image"`, `FILESYSTEM_DIRECTORY = "filesystem.directory"`, `WALLET_ACCOUNT = "wallet.account"` |
| `CapabilityFormat` | `cli.capabilities` | `TEXT = "text"`, `JSON = "json"` |
| `CollectionFailureKind` | `core.contracts` | `TIMEOUT = "timeout"`, `UNAVAILABLE = "unavailable"`, `MALFORMED = "malformed"`, `PERMISSION_DENIED = "permission_denied"`, `UNSUPPORTED = "unsupported"`, `EXECUTION = "execution"` |
| `ComponentRole` | `core.crypto_catalog.models` | `KEY_ESTABLISHMENT = "key_establishment"`, `INTERNAL_HASH = "internal_hash"`, `EXCHANGE_HASH = "exchange_hash"`, `DIGEST = "digest"`, `CONFIDENTIALITY = "confidentiality"`, `AUTHENTICATION = "authentication"`, `INTEGRITY = "integrity"`, `PRF = "prf"`, `TRADITIONAL_COMPONENT = "traditional_component"`, `POST_QUANTUM_COMPONENT = "post_quantum_component"` |
| `Confidence` | `core.vocabulary` | `HIGH = "high"`, `MEDIUM = "medium"`, `LOW = "low"` |
| `CoverageState` | `core.vocabulary` | `COMPLETE = "complete"`, `PARTIAL = "partial"`, `FAILED = "failed"`, `NOT_RUN = "not_run"` |
| `CryptoClassificationStatus` | `core.vocabulary` | `CLASSIFIED = "classified"`, `UNCLASSIFIED = "unclassified"`, `NOT_APPLICABLE_COMPOSITE = "not_applicable_composite"`, `NOT_OBSERVED = "not_observed"` |
| `CryptoPrimitive` | `core.crypto_catalog.models` | `AE = "ae"`, `BLOCK_CIPHER = "block-cipher"`, `COMBINER = "combiner"`, `DRBG = "drbg"`, `HASH = "hash"`, `KDF = "kdf"`, `KEM = "kem"`, `KEY_AGREE = "key-agree"`, `KEY_WRAP = "key-wrap"`, `MAC = "mac"`, `PKE = "pke"`, `SIGNATURE = "signature"`, `STREAM_CIPHER = "stream-cipher"`, `XOF = "xof"`, `OTHER = "other"`, `UNKNOWN = "unknown"` |
| `DigestScope` | `core.crypto_catalog.models` | `CANONICAL_DEFINITION = "canonical_definition"`, `PUBLISHED_BYTES = "published_bytes"` |
| `EntryKind` | `core.crypto_catalog.models` | `CIPHER_SUITE = "cipher_suite"`, `KEY_EXCHANGE = "key_exchange"`, `HOST_KEY = "host_key"`, `CIPHER = "cipher"`, `MAC = "mac"`, `PUBLIC_KEY = "public_key"`, `SIGNATURE = "signature"`, `DIGEST = "digest"`, `PRF = "prf"`, `INTEGRITY = "integrity"` |
| `FailureCategory` | `core.vocabulary` | `LOCAL_OPENSSL_MISSING = "local_openssl_missing"`, `LOCAL_OPENSSL_BROKEN = "local_openssl_broken"`, `LOCAL_OPENSSL_VERSION_UNREADABLE = "local_openssl_version_unreadable"`, `LOCAL_OPENSSL_IS_LIBRESSL = "local_openssl_is_libressl"`, `LOCAL_OPENSSL_TOO_OLD = "local_openssl_too_old"`, `LOCAL_OPENSSL_VERSION_MISMATCH = "local_openssl_version_mismatch"`, `LOCAL_OPENSSL_LACKS_CIPHERSUITE = "local_openssl_lacks_ciphersuite"`, `LOCAL_OPENSSL_LACKS_GROUP = "local_openssl_lacks_group"`, `LOCAL_IKE_SCAN_MISSING = "local_ike_scan_missing"`, `LOCAL_IKE_SCAN_BROKEN = "local_ike_scan_broken"`, `TARGET_SCAN_FAILED = "target_scan_failed"`, `TARGET_CONNECT_FAILED = "target_connect_failed"`, `TLS_CERTIFICATE_VERIFICATION_FAILED = "tls_certificate_verification_failed"`, `TLS_HANDSHAKE_FAILED = "tls_handshake_failed"`, `SMTP_STARTTLS_NOT_ADVERTISED = "smtp_starttls_not_advertised"`, `SMTP_PROTOCOL_FAILED = "smtp_protocol_failed"`, `SNI_REQUIRED_OR_WRONG = "sni_required_or_wrong"`, `MIDDLEBOX_OR_MTU_FAILURE = "middlebox_or_mtu_failure"`, `PARSE_NO_GROUP = "parse_no_group"`, `PARSE_AMBIGUOUS = "parse_ambiguous"`, `UNEXPECTED_GROUP = "unexpected_group"`, `IKE_PROBE_TIMEOUT = "ike_probe_timeout"`, `IKE_TARGET_NO_RESPONSE = "ike_target_no_response"`, `IKE_OUTPUT_LIMIT = "ike_output_limit"`, `IKE_OUTPUT_MALFORMED = "ike_output_malformed"` |
| `HndlExposure` | `core.vocabulary` | `PROTECTED = "protected"`, `PROTECTED_DEFEASIBLE = "protected_defeasible"`, `AT_RISK = "at_risk"`, `UNKNOWN = "unknown"` |
| `HygieneStatus` | `core.vocabulary` | `OK = "ok"`, `ACTION_NEEDED = "action_needed"`, `WEAK = "weak"`, `UNKNOWN = "unknown"` |
| `IKEMode` | `scanners.ike.types` | `IKEV1_MAIN = "ikev1_main"`, `IKEV1_AGGRESSIVE = "ikev1_aggressive"`, `IKEV2 = "ikev2"` |
| `IKEParseStatus` | `scanners.ike.types` | `RESPONDED = "responded"`, `REJECTED = "rejected"`, `NOTIFIED = "notified"`, `UNBOUND = "unbound"`, `NO_RESPONSE = "no_response"` |
| `IkeExchangeMode` | `core.vocabulary` | `IKEV1_MAIN = "ikev1_main"`, `IKEV1_AGGRESSIVE = "ikev1_aggressive"`, `IKEV2 = "ikev2"` |
| `IkeProbeState` | `core.vocabulary` | `NEGOTIATED = "negotiated"`, `OFFERED = "offered"`, `NOT_OFFERED = "not_offered"`, `NOT_TESTABLE = "not_testable"`, `FAILED = "failed"` |
| `IkeTransport` | `core.vocabulary` | `UDP = "udp"`, `NAT_T = "nat_t"` |
| `LaunchStatus` | `scanners.tls.openssl_probe.executor` | `OK = "ok"`, `MISSING = "missing"`, `UNLAUNCHABLE = "unlaunchable"` |
| `MatchStatus` | `core.crypto_catalog.models` | `EXACT = "exact"`, `FAMILY_ONLY = "family_only"`, `UNKNOWN = "unknown"` |
| `ObservationType` | `core.vocabulary` | `NEGOTIATED = "negotiated"`, `OFFERED = "offered"`, `OBSERVED = "observed"`, `INFERRED = "inferred"`, `NOT_OFFERED = "not_offered"`, `NOT_TESTABLE = "not_testable"`, `NO_RESPONSE = "no_response"` |
| `OutputFormat` | `core.vocabulary` | `RICH = "rich"`, `RICH4 = "rich4"`, `JSON = "json"`, `CBOM = "cbom"`, `JSONL = "jsonl"`, `NUCLEI = "nuclei"`, `MARKDOWN = "markdown"`, `PDF = "pdf"`, `HTML = "html"`, `CSV = "csv"`, `SARIF = "sarif"`, `OCSF = "ocsf"` |
| `PqcSupport` | `core.vocabulary` | `HYBRID_OBSERVED = "hybrid_observed"`, `PURE_PQ_OBSERVED = "pure_pq_observed"`, `CLASSICAL_ONLY_OBSERVED = "classical_only_observed"`, `UNKNOWN = "unknown"`, `NOT_TESTABLE = "not_testable"` |
| `ProbeBackend` | `core.probe_plan` | `OPENSSL = "openssl"`, `NATIVE_SERVERHELLO_SELECTOR = "native-serverhello-selector"` |
| `ProbeOutcome` | `core.probe_plan` | `OFFERED = "offered"`, `NOT_OFFERED = "not_offered"`, `NOT_TESTABLE = "not_testable"`, `AMBIGUOUS = "ambiguous"`, `NOT_ATTEMPTED = "not_attempted"` |
| `ProbeRole` | `core.vocabulary` | `HYBRID_READINESS = "hybrid_readiness"`, `CLASSICAL_CONTROL = "classical_control"`, `HYBRID_COVERAGE = "hybrid_coverage"`, `PURE_PQ_COVERAGE = "pure_pq_coverage"`, `CIPHERSUITE_COVERAGE = "ciphersuite_coverage"` |
| `Protocol` | `core.crypto_catalog.models` | `TLS = "tls"`, `SSH = "ssh"`, `IKE = "ike"`, `CERTIFICATE = "certificate"`, `JOSE = "jose"`, `COSE = "cose"`, `DNSSEC = "dnssec"`, `DANE = "dane"`, `DKIM = "dkim"` |
| `QuRating` | `core.quscore` | `A_PLUS = "A+"`, `A = "A"`, `B_PLUS = "B+"`, `B = "B"`, `C = "C"`, `D = "D"`, `F = "F"` |
| `RatingAxis` | `core.crypto_catalog.models` | `CLASSICAL = "classical"`, `QUANTUM = "quantum"`, `DEPLOYMENT = "deployment"` |
| `RatingVerdict` | `core.crypto_catalog.models` | `CLASSICALLY_WEAK = "classically_weak"`, `QUANTUM_VULNERABLE = "quantum_vulnerable"`, `QUANTUM_SAFE = "quantum_safe"`, `DISCOURAGED = "discouraged"`, `PROHIBITED = "prohibited"`, `UNKNOWN = "unknown"` |
| `Readiness` | `core.vocabulary` | `QUANTUM_VULNERABLE = "quantum_vulnerable"`, `CLASSICALLY_WEAK = "classically_weak"`, `TRANSITIONAL_HYBRID = "transitional_hybrid"`, `QUANTUM_SAFE = "quantum_safe"`, `UNKNOWN = "unknown"`, `NOT_APPLICABLE = "not_applicable"` |
| `RuleField` | `core.policy` | `NEGOTIATED_GROUP = "negotiated_group"`, `OBSERVATION_TYPE = "observation_type"`, `FAILURE_CATEGORY = "failure_category"`, `PROBE_ROLE = "probe_role"`, `TLS13_NEGOTIATION = "tls13_negotiation"` |
| `ScoreCategory` | `core.quscore_factors` | `SPF = "spf"`, `DMARC = "dmarc"`, `MTA_STS = "mta_sts"`, `TLS_RPT = "tls_rpt"`, `DANE = "dane"`, `CAA = "caa"`, `DNSSEC = "dnssec"`, `PQ_KEX = "pq_kex"`, `PROTOCOL = "protocol"`, `CIPHER = "cipher"`, `EXPOSURE = "exposure"`, `SIGNATURE = "signature"`, `DKIM = "dkim"`, `PEER = "peer"`, `PROVIDER = "provider"`, `POLICY = "policy"`, `DECLARATION = "declaration"`, `TRANSPORT = "transport"`, `HOST_KEY = "host_key"`, `MAC = "mac"`, `CERTIFICATE = "certificate"`, `SUBJECT_KEY = "subject_key"`, `ISSUER_SIGNATURE = "issuer_signature"`, `KEY_USAGE = "key_usage"`, `VALIDITY = "validity"` |
| `SemanticSignal` | `core.signals` | `HYBRID_PQC = "kex.hybrid_pqc"`, `PURE_PQC = "kex.pure_pqc"`, `CLASSICAL_KEX = "kex.classical"`, `HYBRID_PROBE_FAILED = "kex.hybrid_probe_failed"`, `DOWNGRADE_ACTION_NEEDED = "downgrade.action_needed"`, `AUTHENTICATION_CLASSICAL = "authentication.classical"`, `AUTHENTICATION_PQ = "authentication.pq"`, `CLASSICAL_CERTIFICATE = "certificate.signature.classical"`, `LEGACY_PROTOCOL = "protocol.legacy"`, `WEAK_ALGORITHM = "algorithm.weak"`, `PROTOCOL_ACTION_NEEDED = "protocol.action_needed"`, `HYGIENE_WEAK = "hygiene.weak"` |
| `Severity` | `core.vocabulary` | `CRITICAL = "critical"`, `HIGH = "high"`, `MEDIUM = "medium"`, `LOW = "low"`, `INFO = "info"` |
| `SourceKind` | `core.contracts` | `ENDPOINT = "endpoint"`, `SSH_PUBLIC_KEY = "ssh_public_key"`, `SSH_CONFIG = "ssh_config"`, `CERTIFICATE = "certificate"`, `STATIC_INVENTORY = "static_inventory"`, `CONTAINER_IMAGE = "container_image"`, `FILESYSTEM_DIRECTORY = "filesystem_directory"` |
| `StartTLSMode` | `core.vocabulary` | `SMTP = "smtp"`, `POP3 = "pop3"`, `IMAP = "imap"`, `FTP = "ftp"`, `XMPP = "xmpp"`, `XMPP_SERVER = "xmpp-server"`, `TELNET = "telnet"`, `IRC = "irc"`, `MYSQL = "mysql"`, `POSTGRES = "postgres"`, `LMTP = "lmtp"`, `NNTP = "nntp"`, `SIEVE = "sieve"`, `LDAP = "ldap"` |
| `ToolPolicy` | `core.contracts` | `AUTO = "auto"`, `NATIVE = "native"`, `OPENSSL = "openssl"`, `SSH_AUDIT = "ssh-audit"`, `IKE_SCAN = "ike-scan"` |
<!-- END GENERATED: enum-table -->

</details>

## Classes and annotated fields

In a [native report](json-schema.md#2-top-level-fields), both the observation
and the finding can have `confidence: "high"`. The first describes the
observation. The second describes the conclusion drawn from it. Only the
finding carries a severity.

[![ScanResult contains Evidence and Finding records. Both reference Confidence. Evidence also uses ObservationType and Finding uses Severity.](../diagrams/architecture/model-relationships.svg)](../diagrams/architecture/model-relationships.svg)

The [generator](../../scripts/gen_data_model.py) reads class-level field
annotations. `Evidence[]` means a collection of `Evidence` records. A dash
means no direct reference in that column. The index excludes method calls,
imports and inherited fields. It leaves aliases such as
[`ReportTarget`](../architecture/data-model.md#1-report-subjects-and-assessments)
unexpanded.

For example, [`DNSObservation`](../../src/qureddy/core/dns.py) inherits
`keys`, `delegations` and `details` from
[`DNSInventory`](../../src/qureddy/core/dns_inventory.py). Look up the
base class to find all three record types.

<details>
<summary>Look up a class, its source file and its field types</summary>

<!-- BEGIN GENERATED: class-graph -->
| Class and source | Class references | Enum references |
| --- | --- | --- |
| [`ARCObservation`](../../src/qureddy/core/email_arc.py) | `ARCSignature[]` | — |
| [`ARCSignature`](../../src/qureddy/core/email_arc.py) | — | — |
| [`AccountDecoded`](../../src/qureddy/scanners/wallet/ethereum.py) | — | — |
| [`AccountFacts`](../../src/qureddy/scanners/wallet/ethereum.py) | `HttpExchange[]` | — |
| [`AddressProfile`](../../src/qureddy/scanners/wallet/profiles.py) | — | — |
| [`AlgorithmFacts`](../../src/qureddy/core/crypto_catalog/models.py) | `RbgCondition` | `CryptoPrimitive` |
| [`AlgorithmProfile`](../../src/qureddy/core/algorithm_profile.py) | — | — |
| [`AlgorithmSpec`](../../src/qureddy/core/crypto_catalog/models.py) | `AlgorithmFacts`, `Identifier[]`, `NistReference`, `Rating[]`, `SourceRef[]` | — |
| [`AlgorithmUse`](../../src/qureddy/core/crypto_catalog/models.py) | — | `ComponentRole` |
| [`Asset`](../../src/qureddy/core/models.py) | `RegistryIdentifier[]` | — |
| [`AxisStatus`](../../src/qureddy/core/vocabulary.py) (enum) | — | — |
| [`BreachSafePolicy`](../../src/qureddy/core/crypto_catalog/models.py) | — | — |
| [`Builder`](../../src/qureddy/scanners/wallet/record.py) | — | — |
| [`CAAProjection`](../../src/qureddy/core/dns_caa.py) | — | — |
| [`CWEInfo`](../../src/qureddy/core/cwe.py) | — | — |
| [`Capability`](../../src/qureddy/core/contracts.py) (enum) | — | — |
| [`CapabilityFormat`](../../src/qureddy/cli/capabilities.py) (enum) | — | — |
| [`CatalogCompileError`](../../src/qureddy/core/crypto_catalog/compiler.py) | — | — |
| [`CatalogDefinition`](../../src/qureddy/core/crypto_catalog/models.py) | `AlgorithmSpec[]`, `NistPublication`, `NistRecord`, `ProtocolEntry[]`, `SourceRecord[]`, `VendorId[]` | — |
| [`CatalogModel`](../../src/qureddy/core/crypto_catalog/models.py) | — | — |
| [`CatalogReceipt`](../../src/qureddy/core/crypto_catalog/models.py) | — | `DigestScope` |
| [`CbomError`](../../src/qureddy/core/errors.py) | — | — |
| [`CbomkitTheiaAdapter`](../../src/qureddy/scanners/artifact/adapter.py) | — | — |
| [`CertSignature`](../../src/qureddy/scanners/tls/cert_sig.py) | — | — |
| [`CertificateDetails`](../../src/qureddy/core/certificate.py) | `ChainPosition` | — |
| [`CertificateObservation`](../../src/qureddy/core/certificate.py) | `ChainPosition` | — |
| [`CertificateParseError`](../../src/qureddy/core/errors.py) | — | — |
| [`CertificateScanner`](../../src/qureddy/scanners/cert/scanner.py) | — | — |
| [`CertificateScore`](../../src/qureddy/core/certificate_score.py) | `ScoreFactor[]` | — |
| [`ChainFacts`](../../src/qureddy/scanners/wallet/indexer.py) | `HttpExchange[]`, `Signature[]` | — |
| [`ChainPosition`](../../src/qureddy/core/certificate.py) | — | — |
| [`CipherSuiteParts`](../../src/qureddy/output/cbom_cipher.py) | — | — |
| [`Classification`](../../src/qureddy/core/crypto_catalog/models.py) | `CatalogReceipt`, `Rating[]` | `MatchStatus`, `Protocol` |
| [`CollectionFailure`](../../src/qureddy/core/contracts.py) | — | `CollectionFailureKind` |
| [`CollectionFailureKind`](../../src/qureddy/core/contracts.py) (enum) | — | — |
| [`CollectionResult`](../../src/qureddy/core/contracts.py) | `CollectionFailure`, `ScanResult` | — |
| [`Collector`](../../src/qureddy/core/contracts.py) | — | `Capability[]` |
| [`CollectorRegistry`](../../src/qureddy/core/registry.py) | `Collector[]` | — |
| [`CollectorSelectionError`](../../src/qureddy/core/registry.py) | — | — |
| [`ComponentRole`](../../src/qureddy/core/crypto_catalog/models.py) (enum) | — | — |
| [`Confidence`](../../src/qureddy/core/vocabulary.py) (enum) | — | — |
| [`CoverageReceipt`](../../src/qureddy/core/coverage.py) | — | `CoverageState`, `FailureCategory` |
| [`CoverageState`](../../src/qureddy/core/vocabulary.py) (enum) | — | — |
| [`CryptoCatalogSnapshot`](../../src/qureddy/core/crypto_catalog/snapshot.py) | `AlgorithmSpec[]`, `CatalogReceipt`, `NistPublication[]`, `NistRecord[]`, `ProtocolEntry[]`, `VendorId[]` | `ComponentRole[]` |
| [`CryptoClassificationStatus`](../../src/qureddy/core/vocabulary.py) (enum) | — | — |
| [`CryptoMetadata`](../../src/qureddy/core/crypto_metadata.py) | — | `CryptoClassificationStatus` |
| [`CryptoPrimitive`](../../src/qureddy/core/crypto_catalog/models.py) (enum) | — | — |
| [`DKIMAssessment`](../../src/qureddy/core/email.py) | — | — |
| [`DKIMSignature`](../../src/qureddy/core/email.py) | `SigningKey` | — |
| [`DNSDomainTarget`](../../src/qureddy/core/target_models.py) | — | — |
| [`DNSInventory`](../../src/qureddy/core/dns_inventory.py) | `DNSKeyDetail[]`, `DelegationDetail[]`, `RRSIGDetail[]` | — |
| [`DNSKeyDetail`](../../src/qureddy/core/dns_inventory.py) | — | — |
| [`DNSMaterial`](../../src/qureddy/core/dns_assets.py) | — | — |
| [`DNSObservation`](../../src/qureddy/core/dns.py) | `CAAProjection`, `DNSPublication`, `TLSAAssociation[]` | — |
| [`DNSPublication`](../../src/qureddy/core/dns_publication.py) | — | — |
| [`DNSRecord`](../../src/qureddy/core/dns.py) | — | — |
| [`DNSResponse`](../../src/qureddy/core/dns.py) | — | — |
| [`DNSScore`](../../src/qureddy/core/dns_score.py) | `ScoreFactor[]` | — |
| [`DailyRate`](../../src/qureddy/core/email_provider.py) | — | — |
| [`DecodedAddress`](../../src/qureddy/scanners/wallet/address.py) | — | — |
| [`DelegationDetail`](../../src/qureddy/core/dns_inventory.py) | — | — |
| [`DeliveryContext`](../../src/qureddy/core/email_policy.py) | `ARCObservation`, `MailPolicy`, `MailRoute`, `MailSession`, `ReportDestinations` | — |
| [`DigestScope`](../../src/qureddy/core/crypto_catalog/models.py) (enum) | — | — |
| [`EmailDomainTarget`](../../src/qureddy/core/target_models.py) | — | — |
| [`EmailProfile`](../../src/qureddy/scanners/email/profile.py) | — | — |
| [`EmailReceipt`](../../src/qureddy/core/email.py) | `DNSRecord[]`, `MailDelivery`, `MailDelivery[]`, `PostmasterReport` | — |
| [`EmailScore`](../../src/qureddy/core/email_score.py) | `ScoreFactor[]` | — |
| [`EntryKind`](../../src/qureddy/core/crypto_catalog/models.py) (enum) | — | — |
| [`Evidence`](../../src/qureddy/core/models.py) | `CertificateDetails`, `DNSObservation`, `IkeInstalledSession`, `IkeSession`, `ProbeResult`, `RegistryIdentifier[]` | `Confidence`, `CryptoClassificationStatus`, `FailureCategory`, `IkeExchangeMode`, `IkeProbeState`, `IkeTransport`, `ObservationType`, `ProbeRole` |
| [`ExternalToolDependency`](../../src/qureddy/core/probe_models.py) | — | `FailureCategory` |
| [`FailureCategory`](../../src/qureddy/core/vocabulary.py) (enum) | — | — |
| [`Finding`](../../src/qureddy/core/models.py) | `DKIMAssessment`, `PostmasterAssessment`, `RegistryIdentifier[]` | `Confidence`, `CryptoClassificationStatus`, `IkeExchangeMode`, `IkeExchangeMode[]`, `IkeProbeState`, `IkeTransport`, `Readiness`, `Severity` |
| [`HndlExposure`](../../src/qureddy/core/vocabulary.py) (enum) | — | — |
| [`HttpExchange`](../../src/qureddy/scanners/wallet/indexer.py) | — | — |
| [`HygieneStatus`](../../src/qureddy/core/vocabulary.py) (enum) | — | — |
| [`IKEMode`](../../src/qureddy/scanners/ike/types.py) (enum) | — | — |
| [`IKEParseStatus`](../../src/qureddy/scanners/ike/types.py) (enum) | — | — |
| [`IKEScanner`](../../src/qureddy/scanners/ike/scanner.py) | — | — |
| [`Identifier`](../../src/qureddy/core/crypto_catalog/models.py) | — | — |
| [`IkeExchangeMode`](../../src/qureddy/core/vocabulary.py) (enum) | — | — |
| [`IkeInstalledSession`](../../src/qureddy/core/models.py) | — | — |
| [`IkeProbeResult`](../../src/qureddy/scanners/ike/adapter.py) | `CollectionFailure`, `Evidence[]` | — |
| [`IkeProbeState`](../../src/qureddy/core/vocabulary.py) (enum) | — | — |
| [`IkeScanAdapter`](../../src/qureddy/scanners/ike/adapter.py) | — | — |
| [`IkeSession`](../../src/qureddy/core/models.py) | — | — |
| [`IkeTransport`](../../src/qureddy/core/vocabulary.py) (enum) | — | — |
| [`InterpretationDisplay`](../../src/qureddy/core/evaluation.py) | `PostureEvaluation` | — |
| [`InvalidEsploraResponse`](../../src/qureddy/scanners/wallet/esplora.py) | — | — |
| [`LaunchStatus`](../../src/qureddy/scanners/tls/openssl_probe/executor.py) (enum) | — | — |
| [`LegacyProtocolResult`](../../src/qureddy/scanners/tls/legacy_probe.py) | — | — |
| [`LocalOpenSSLBroken`](../../src/qureddy/core/errors.py) | — | — |
| [`LocalOpenSSLIsLibreSSL`](../../src/qureddy/core/errors.py) | — | — |
| [`LocalOpenSSLLacksGroup`](../../src/qureddy/core/errors.py) | — | — |
| [`LocalOpenSSLMissing`](../../src/qureddy/core/errors.py) | — | — |
| [`LocalOpenSSLTooOld`](../../src/qureddy/core/errors.py) | — | — |
| [`LocalOpenSSLVersionMismatch`](../../src/qureddy/core/errors.py) | — | — |
| [`LocalOpenSSLVersionUnreadable`](../../src/qureddy/core/errors.py) | — | — |
| [`LocalProbeError`](../../src/qureddy/scanners/ike/native.py) | — | — |
| [`LoopbackResolver`](../../src/qureddy/scanners/common/dns_resolver.py) | — | — |
| [`MailDelivery`](../../src/qureddy/core/email.py) | `DKIMSignature[]` | — |
| [`MailPolicy`](../../src/qureddy/core/email_policy.py) | — | — |
| [`MailRecord`](../../src/qureddy/core/email_policy.py) | — | — |
| [`MailRoute`](../../src/qureddy/core/email_policy.py) | — | — |
| [`MailSession`](../../src/qureddy/core/email_policy.py) | — | — |
| [`MatchStatus`](../../src/qureddy/core/crypto_catalog/models.py) (enum) | — | — |
| [`NativeIkeAdapter`](../../src/qureddy/scanners/ike/native_adapter.py) | — | — |
| [`NativeProbe`](../../src/qureddy/scanners/ike/native.py) | `ParsedIKEResponse` | — |
| [`NativeSSHCollector`](../../src/qureddy/collectors/native.py) | — | — |
| [`NativeSuite`](../../src/qureddy/scanners/tls/native_selector.py) | — | — |
| [`NativeTLSCollector`](../../src/qureddy/collectors/native.py) | — | — |
| [`NistLevels`](../../src/qureddy/core/nist_levels.py) | — | — |
| [`NistPhase`](../../src/qureddy/core/crypto_catalog/guidance.py) | — | — |
| [`NistPublication`](../../src/qureddy/core/crypto_catalog/models.py) | — | — |
| [`NistRecord`](../../src/qureddy/core/crypto_catalog/guidance.py) | `NistStatus[]`, `_Condition[]`, `_Related[]`, `_Strength` | — |
| [`NistReference`](../../src/qureddy/core/crypto_catalog/guidance.py) | `_Parameters` | — |
| [`NistStatus`](../../src/qureddy/core/crypto_catalog/guidance.py) | `NistPhase[]`, `_Citation[]`, `_Condition[]`, `_Constraints` | — |
| [`NucleiClassification`](../../src/qureddy/output/nuclei_jsonl.py) | — | — |
| [`NucleiEvent`](../../src/qureddy/output/nuclei_jsonl.py) | `NucleiInfo` | — |
| [`NucleiInfo`](../../src/qureddy/output/nuclei_jsonl.py) | `NucleiClassification` | — |
| [`ObservationType`](../../src/qureddy/core/vocabulary.py) (enum) | — | — |
| [`OpenSSLDependency`](../../src/qureddy/core/probe_models.py) | — | `FailureCategory` |
| [`OpenSSLInventories`](../../src/qureddy/scanners/tls/openssl_probe/capability.py) | — | — |
| [`OpenSSLOutcome`](../../src/qureddy/scanners/tls/openssl_probe/executor.py) | — | `LaunchStatus` |
| [`OutputFormat`](../../src/qureddy/core/vocabulary.py) (enum) | — | — |
| [`ParsedIKEResponse`](../../src/qureddy/scanners/ike/parser.py) | — | `IKEMode`, `IKEParseStatus` |
| [`ParsedNegotiation`](../../src/qureddy/scanners/tls/parse.py) | — | `FailureCategory` |
| [`PolicyHTTPSConnection`](../../src/qureddy/scanners/email/policy_https.py) | — | — |
| [`PolicyRule`](../../src/qureddy/core/policy.py) | `RuleCondition[]` | `Confidence`, `Readiness`, `Severity` |
| [`PostmasterAssessment`](../../src/qureddy/core/email_compliance.py) | `PostmasterVerdict` | — |
| [`PostmasterExport`](../../src/qureddy/scanners/email/postmaster.py) | `_Compliance`, `_Page[]`, `_Request` | — |
| [`PostmasterReport`](../../src/qureddy/core/email_provider.py) | `DailyRate[]`, `RateQuery` | — |
| [`PostmasterVerdict`](../../src/qureddy/core/email_compliance.py) | — | — |
| [`PostureAxes`](../../src/qureddy/core/evaluation.py) | — | `AxisStatus`, `PqcSupport` |
| [`PostureEvaluation`](../../src/qureddy/core/evaluation.py) | — | — |
| [`PostureFacts`](../../src/qureddy/scanners/common/evaluation/facts.py) | — | `AxisStatus`, `HndlExposure`, `HygieneStatus`, `PqcSupport` |
| [`PostureSignals`](../../src/qureddy/scanners/common/evaluation/facts.py) | — | `AxisStatus`, `SemanticSignal[]` |
| [`PqcSupport`](../../src/qureddy/core/vocabulary.py) (enum) | — | — |
| [`ProbeAttempt`](../../src/qureddy/core/probe_plan.py) | — | `ProbeBackend`, `ProbeOutcome` |
| [`ProbeBackend`](../../src/qureddy/core/probe_plan.py) (enum) | — | — |
| [`ProbeCandidate`](../../src/qureddy/core/probe_plan.py) | — | `ProbeBackend` |
| [`ProbeCommand`](../../src/qureddy/core/probe_models.py) | — | — |
| [`ProbeCoverageEntry`](../../src/qureddy/core/probe_plan.py) | `ProbeAttempt[]` | `ProbeOutcome` |
| [`ProbeLimits`](../../src/qureddy/core/probe_plan.py) | — | — |
| [`ProbeOutcome`](../../src/qureddy/core/probe_plan.py) (enum) | — | — |
| [`ProbePlan`](../../src/qureddy/core/probe_plan.py) | `CatalogReceipt`, `ProbeCandidate[]`, `ProbeLimits` | — |
| [`ProbeReceipt`](../../src/qureddy/core/probe_plan.py) | `ProbeCoverageEntry[]`, `ProbePlan` | — |
| [`ProbeResult`](../../src/qureddy/core/probe_models.py) | `ProbeCommand` | `FailureCategory` |
| [`ProbeRole`](../../src/qureddy/core/vocabulary.py) (enum) | — | — |
| [`ProcessOutput`](../../src/qureddy/scanners/common/process.py) | — | — |
| [`Protocol`](../../src/qureddy/core/crypto_catalog/models.py) (enum) | — | — |
| [`ProtocolEntry`](../../src/qureddy/core/crypto_catalog/models.py) | `AlgorithmUse[]`, `BreachSafePolicy`, `Identifier[]`, `Rating[]`, `SourceRef[]` | `EntryKind`, `Protocol` |
| [`ProtocolScore`](../../src/qureddy/core/protocol_score.py) | `ScoreFactor[]` | — |
| [`PublicKeyAsset`](../../src/qureddy/output/cbom_public_key.py) | — | — |
| [`QuRating`](../../src/qureddy/core/quscore.py) (enum) | — | — |
| [`QuScoreResult`](../../src/qureddy/core/quscore.py) | `ScoreFactor[]` | — |
| [`QureddyError`](../../src/qureddy/core/errors.py) | — | — |
| [`RRSIGDetail`](../../src/qureddy/core/dnssec.py) | — | — |
| [`RateDefinition`](../../src/qureddy/core/email_provider.py) | — | — |
| [`RateQuery`](../../src/qureddy/core/email_provider.py) | `RateDefinition` | — |
| [`Rating`](../../src/qureddy/core/crypto_catalog/models.py) | `SourceRef[]` | `RatingAxis`, `RatingVerdict` |
| [`RatingAxis`](../../src/qureddy/core/crypto_catalog/models.py) (enum) | — | — |
| [`RatingVerdict`](../../src/qureddy/core/crypto_catalog/models.py) (enum) | — | — |
| [`RbgCondition`](../../src/qureddy/core/crypto_catalog/models.py) | — | — |
| [`Readiness`](../../src/qureddy/core/vocabulary.py) (enum) | — | — |
| [`RegistryIdentifier`](../../src/qureddy/core/registry_identifiers.py) | — | — |
| [`RenderIndex`](../../src/qureddy/output/index.py) | `Asset`, `Evidence`, `Finding`, `ScanResult` | — |
| [`ReportDestinations`](../../src/qureddy/core/email_policy.py) | — | — |
| [`RetryConfig`](../../src/qureddy/scanners/tls/scanner.py) | — | `FailureCategory[]` |
| [`RetryConfigError`](../../src/qureddy/core/errors.py) | — | — |
| [`RuleCondition`](../../src/qureddy/core/policy.py) | — | `FailureCategory`, `FailureCategory[]`, `ObservationType`, `ProbeRole`, `RuleField` |
| [`RuleField`](../../src/qureddy/core/policy.py) (enum) | — | — |
| [`SSHOffer`](../../src/qureddy/scanners/ssh/probe.py) | `SSHServerIdentity` | — |
| [`SSHProbeError`](../../src/qureddy/core/errors.py) | — | — |
| [`SSHScanner`](../../src/qureddy/scanners/ssh/scanner.py) | — | — |
| [`SSHServerIdentity`](../../src/qureddy/scanners/ssh/probe.py) | — | — |
| [`STSObservation`](../../src/qureddy/core/email_sts.py) | — | — |
| [`SavedKey`](../../src/qureddy/scanners/email/saved_key.py) | `SigningKey` | — |
| [`ScanCollector`](../../src/qureddy/core/contracts.py) | — | — |
| [`ScanInterpretation`](../../src/qureddy/core/evaluation.py) | `InterpretationDisplay`, `PostureAxes` | `HndlExposure`, `HygieneStatus`, `Readiness` |
| [`ScanMetadata`](../../src/qureddy/core/probe_models.py) | `ScanProvenance` | — |
| [`ScanProvenance`](../../src/qureddy/core/probe_models.py) | — | — |
| [`ScanResult`](../../src/qureddy/core/models.py) | `Asset[]`, `CoverageReceipt[]`, `Evidence[]`, `Finding[]`, `ScanMetadata`, `ScanSummary` | — |
| [`ScanSource`](../../src/qureddy/core/contracts.py) | — | `SourceKind` |
| [`ScanSummary`](../../src/qureddy/core/models.py) | `EmailScore`, `NistLevels`, `ScanInterpretation`, `SignatureExposure[]` | `FailureCategory`, `Readiness`, `Severity` |
| [`ScanTarget`](../../src/qureddy/core/target_models.py) | — | `StartTLSMode` |
| [`Scanner`](../../src/qureddy/core/contracts.py) | — | — |
| [`ScoreCategory`](../../src/qureddy/core/quscore_factors.py) (enum) | — | — |
| [`ScoreFactor`](../../src/qureddy/core/quscore_factors.py) | — | `ScoreCategory` |
| [`SelectedFiles`](../../src/qureddy/cli/_options.py) | — | `OutputFormat[]` |
| [`SemanticSignal`](../../src/qureddy/core/signals.py) (enum) | — | — |
| [`Session`](../../src/qureddy/scanners/ike/strongswan.py) | `IkeSession`, `ParsedIKEResponse` | — |
| [`Severity`](../../src/qureddy/core/vocabulary.py) (enum) | — | — |
| [`Signature`](../../src/qureddy/scanners/wallet/indexer.py) | — | — |
| [`SignatureExposure`](../../src/qureddy/core/signature_exposure.py) | `_Status` | — |
| [`SigningDNS`](../../src/qureddy/scanners/email/signing_dns.py) | — | — |
| [`SigningKey`](../../src/qureddy/core/email_policy.py) | — | — |
| [`SourceKind`](../../src/qureddy/core/contracts.py) (enum) | — | — |
| [`SourceRecord`](../../src/qureddy/core/crypto_catalog/models.py) | — | — |
| [`SourceRef`](../../src/qureddy/core/crypto_catalog/models.py) | — | — |
| [`StartTLSMode`](../../src/qureddy/core/vocabulary.py) (enum) | — | — |
| [`TLSAAssociation`](../../src/qureddy/core/dns_tlsa.py) | — | — |
| [`TLSScanner`](../../src/qureddy/scanners/tls/scanner.py) | — | — |
| [`TargetParseError`](../../src/qureddy/core/errors.py) | — | — |
| [`Tls12KeyExchangePolicy`](../../src/qureddy/core/tls_kex_policy.py) | — | — |
| [`Tls13Suite`](../../src/qureddy/core/crypto_catalog/builtin.py) | `AlgorithmSpec` | — |
| [`ToolAdapter`](../../src/qureddy/core/contracts.py) | — | `Capability[]` |
| [`ToolPolicy`](../../src/qureddy/core/contracts.py) (enum) | — | — |
| [`UsageDecision`](../../src/qureddy/core/crypto_catalog/evaluation.py) | `NistPhase`, `NistStatus[]` | — |
| [`ValidatorRecord`](../../src/qureddy/core/dns.py) | — | — |
| [`VendorId`](../../src/qureddy/core/crypto_catalog/models.py) | `SourceRef[]` | — |
| [`WalletScanner`](../../src/qureddy/scanners/wallet/scanner.py) | — | — |
| [`_AlgorithmFields`](../../src/qureddy/scanners/tls/_evidence.py) | — | — |
| [`_BoundedCapture`](../../src/qureddy/scanners/common/process.py) | — | — |
| [`_Citation`](../../src/qureddy/core/crypto_catalog/guidance.py) | `_Locator` | — |
| [`_Compliance`](../../src/qureddy/scanners/email/postmaster.py) | `_ComplianceData` | — |
| [`_ComplianceData`](../../src/qureddy/scanners/email/postmaster.py) | `_Deliverability`, `_Row[]`, `_Verdict` | — |
| [`_Condition`](../../src/qureddy/core/crypto_catalog/guidance.py) | `_Locator` | — |
| [`_Constraints`](../../src/qureddy/core/crypto_catalog/guidance.py) | `_Interval` | — |
| [`_Date`](../../src/qureddy/scanners/email/postmaster.py) | — | — |
| [`_Deliverability`](../../src/qureddy/scanners/email/postmaster.py) | `_Status` | — |
| [`_Export`](../../src/qureddy/scanners/email/exchange.py) | — | — |
| [`_FindingEvidence`](../../src/qureddy/scanners/common/metadata.py) | — | `Confidence` |
| [`_Guidance`](../../src/qureddy/core/crypto_catalog/guidance.py) | — | — |
| [`_Identified`](../../src/qureddy/output/index.py) | — | — |
| [`_IkeProbeFields`](../../src/qureddy/scanners/ike/evidence.py) | — | `IkeExchangeMode`, `IkeProbeState`, `IkeTransport` |
| [`_Inbox`](../../src/qureddy/scanners/email/imap_inbox.py) | — | — |
| [`_Interval`](../../src/qureddy/core/crypto_catalog/guidance.py) | — | — |
| [`_InvalidSVGError`](../../src/qureddy/scanners/email/bimi_svg.py) | — | — |
| [`_KexFindingFields`](../../src/qureddy/scanners/ssh/scanner.py) | — | `Confidence` |
| [`_KeyReference`](../../src/qureddy/core/dns_inventory.py) | — | — |
| [`_LocalOpenSSLProblem`](../../src/qureddy/core/errors.py) | — | — |
| [`_Locator`](../../src/qureddy/core/crypto_catalog/guidance.py) | — | — |
| [`_Method`](../../src/qureddy/scanners/common/dns_crypto_findings.py) | — | — |
| [`_Metric`](../../src/qureddy/scanners/email/postmaster.py) | — | — |
| [`_NativeEndpointCollector`](../../src/qureddy/collectors/native.py) | — | — |
| [`_Offer`](../../src/qureddy/core/ssh_score.py) | — | — |
| [`_OptionalAxisContext`](../../src/qureddy/scanners/tls/_optional_axes.py) | `Asset`, `ScanTarget`, `TLSScanner` | — |
| [`_Page`](../../src/qureddy/scanners/email/postmaster.py) | `_Stat[]` | — |
| [`_Parameters`](../../src/qureddy/core/crypto_catalog/guidance.py) | — | — |
| [`_PortlessTarget`](../../src/qureddy/core/target_models.py) | — | — |
| [`_Range`](../../src/qureddy/scanners/email/postmaster.py) | `_Date` | — |
| [`_Receiver`](../../src/qureddy/scanners/email/exchange.py) | — | — |
| [`_Related`](../../src/qureddy/core/crypto_catalog/guidance.py) | `_Locator` | — |
| [`_ReportBuffer`](../../src/qureddy/cli/_render.py) | — | — |
| [`_Request`](../../src/qureddy/scanners/email/postmaster.py) | `_Metric[]`, `_TimeQuery` | — |
| [`_RootGroup`](../../src/qureddy/cli/main.py) | — | — |
| [`_Row`](../../src/qureddy/scanners/email/postmaster.py) | `_Status` | — |
| [`_Selection`](../../src/qureddy/scanners/ike/native.py) | — | — |
| [`_Server`](../../src/qureddy/scanners/email/exchange.py) | — | — |
| [`_Stat`](../../src/qureddy/scanners/email/postmaster.py) | `_Date` | — |
| [`_StaticProfile`](../../src/qureddy/scanners/email/bimi_svg.py) | — | — |
| [`_Status`](../../src/qureddy/scanners/email/postmaster.py) | — | — |
| [`_Strength`](../../src/qureddy/core/crypto_catalog/guidance.py) | — | — |
| [`_Sweep`](../../src/qureddy/scanners/ike/native_sweep.py) | `NativeProbe[]` | — |
| [`_TimeQuery`](../../src/qureddy/scanners/email/postmaster.py) | `_Date[]`, `_Range[]` | — |
| [`_UnsupportedSVGError`](../../src/qureddy/scanners/email/bimi_svg.py) | — | — |
| [`_Verdict`](../../src/qureddy/scanners/email/postmaster.py) | `_Status` | — |
| [`_VisibleText`](../../src/qureddy/output/email_document.py) | — | — |
| [`_Wire`](../../src/qureddy/scanners/email/postmaster.py) | — | — |
<!-- END GENERATED: class-graph -->

</details>

## Regenerate the catalog

With the [development environment](../engineering/development.md#3-set-up-a-development-environment)
ready, run these commands at the repository root after a model change.

```bash
uv run --locked python scripts/gen_data_model.py --write
uv run --locked python scripts/gen_data_model.py --check
```

`--write` updates both tables. `--check` exits `0` when they match the
source and `1` when they differ. The [catalog tests](../../tests/test_gen_data_model.py)
also check that the standalone `--graph` export includes every class.

[Result tree](../architecture/data-model.md#2-the-result-tree) · [JSON fields](json-schema.md)
