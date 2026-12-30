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

Look up enum members, serialized values and class relationships in [`src/qureddy`](../../src/qureddy/). The [generator](../../scripts/gen_data_model.py) reads Python declarations from this checkout.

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
| `ComponentRole` | `core.crypto_catalog.models` | `KEY_ESTABLISHMENT = "key_establishment"`, `CONFIDENTIALITY = "confidentiality"`, `AUTHENTICATION = "authentication"`, `INTEGRITY = "integrity"`, `PRF = "prf"`, `TRADITIONAL_COMPONENT = "traditional_component"`, `POST_QUANTUM_COMPONENT = "post_quantum_component"` |
| `Confidence` | `core.vocabulary` | `HIGH = "high"`, `MEDIUM = "medium"`, `LOW = "low"` |
| `CoverageState` | `core.vocabulary` | `COMPLETE = "complete"`, `PARTIAL = "partial"`, `FAILED = "failed"`, `NOT_RUN = "not_run"` |
| `CryptoClassificationStatus` | `core.vocabulary` | `CLASSIFIED = "classified"`, `UNCLASSIFIED = "unclassified"`, `NOT_APPLICABLE_COMPOSITE = "not_applicable_composite"`, `NOT_OBSERVED = "not_observed"` |
| `CryptoPrimitive` | `core.crypto_catalog.models` | `AE = "ae"`, `BLOCK_CIPHER = "block-cipher"`, `COMBINER = "combiner"`, `DRBG = "drbg"`, `HASH = "hash"`, `KDF = "kdf"`, `KEM = "kem"`, `KEY_AGREE = "key-agree"`, `KEY_WRAP = "key-wrap"`, `MAC = "mac"`, `PKE = "pke"`, `SIGNATURE = "signature"`, `STREAM_CIPHER = "stream-cipher"`, `XOF = "xof"`, `OTHER = "other"`, `UNKNOWN = "unknown"` |
| `DigestScope` | `core.crypto_catalog.models` | `CANONICAL_DEFINITION = "canonical_definition"`, `PUBLISHED_BYTES = "published_bytes"` |
| `EntryKind` | `core.crypto_catalog.models` | `CIPHER_SUITE = "cipher_suite"`, `KEY_EXCHANGE = "key_exchange"`, `HOST_KEY = "host_key"`, `CIPHER = "cipher"`, `MAC = "mac"`, `PUBLIC_KEY = "public_key"`, `PRF = "prf"`, `INTEGRITY = "integrity"` |
| `FailureCategory` | `core.vocabulary` | `LOCAL_OPENSSL_MISSING = "local_openssl_missing"`, `LOCAL_OPENSSL_BROKEN = "local_openssl_broken"`, `LOCAL_OPENSSL_VERSION_UNREADABLE = "local_openssl_version_unreadable"`, `LOCAL_OPENSSL_IS_LIBRESSL = "local_openssl_is_libressl"`, `LOCAL_OPENSSL_TOO_OLD = "local_openssl_too_old"`, `LOCAL_OPENSSL_VERSION_MISMATCH = "local_openssl_version_mismatch"`, `LOCAL_OPENSSL_LACKS_CIPHERSUITE = "local_openssl_lacks_ciphersuite"`, `LOCAL_OPENSSL_LACKS_GROUP = "local_openssl_lacks_group"`, `LOCAL_IKE_SCAN_MISSING = "local_ike_scan_missing"`, `LOCAL_IKE_SCAN_BROKEN = "local_ike_scan_broken"`, `TARGET_SCAN_FAILED = "target_scan_failed"`, `TARGET_CONNECT_FAILED = "target_connect_failed"`, `TLS_CERTIFICATE_VERIFICATION_FAILED = "tls_certificate_verification_failed"`, `TLS_HANDSHAKE_FAILED = "tls_handshake_failed"`, `SMTP_STARTTLS_NOT_ADVERTISED = "smtp_starttls_not_advertised"`, `SMTP_PROTOCOL_FAILED = "smtp_protocol_failed"`, `SNI_REQUIRED_OR_WRONG = "sni_required_or_wrong"`, `MIDDLEBOX_OR_MTU_FAILURE = "middlebox_or_mtu_failure"`, `PARSE_NO_GROUP = "parse_no_group"`, `PARSE_AMBIGUOUS = "parse_ambiguous"`, `UNEXPECTED_GROUP = "unexpected_group"`, `IKE_PROBE_TIMEOUT = "ike_probe_timeout"`, `IKE_TARGET_NO_RESPONSE = "ike_target_no_response"`, `IKE_OUTPUT_LIMIT = "ike_output_limit"`, `IKE_OUTPUT_MALFORMED = "ike_output_malformed"` |
| `HndlExposure` | `core.vocabulary` | `PROTECTED = "protected"`, `PROTECTED_DEFEASIBLE = "protected_defeasible"`, `AT_RISK = "at_risk"`, `UNKNOWN = "unknown"` |
| `HygieneStatus` | `core.vocabulary` | `OK = "ok"`, `ACTION_NEEDED = "action_needed"`, `WEAK = "weak"`, `UNKNOWN = "unknown"` |
| `IKEMode` | `scanners.ike.types` | `IKEV1_MAIN = "ikev1_main"`, `IKEV1_AGGRESSIVE = "ikev1_aggressive"`, `IKEV2 = "ikev2"` |
| `IKEParseStatus` | `scanners.ike.types` | `RESPONDED = "responded"`, `REJECTED = "rejected"`, `UNBOUND = "unbound"`, `NO_RESPONSE = "no_response"` |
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
| `Protocol` | `core.crypto_catalog.models` | `TLS = "tls"`, `SSH = "ssh"`, `IKE = "ike"`, `CERTIFICATE = "certificate"` |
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

The generator reads names in class-level type annotations. A diamond
(`*--`) marks a field that contains a model. An arrow (`-->`) marks an
enum reference. A star marks a collection. The generator skips function
calls, imports and inheritance. It also leaves type aliases unexpanded,
so the [result tree](../architecture/data-model.md#2-the-result-tree) shows target types that have no
direct edge from `ScanResult` in the generated graph.

[![ScanResult contains Evidence and Finding records. Both reference Confidence. Evidence also uses ObservationType and Finding uses Severity.](../diagrams/architecture/model-relationships.svg)](../diagrams/architecture/model-relationships.svg)

<details>
<summary>View the ownership and enum relationships in Mermaid</summary>

```mermaid
flowchart TD
    accTitle: Reading ownership and enum references in the class graph
    accDescr: ScanResult owns evidence and findings. Both use Confidence. Evidence also references ObservationType and findings reference Severity.
    ScanResult:::focus -->|owns| Evidence
    ScanResult -->|owns| Finding
    Evidence -->|references| ObservationType
    Evidence -->|references| Confidence:::result
    Finding -->|references| Confidence
    Finding -->|references| Severity
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

<details>
<summary>Expand the full generated graph of class relationships and enum references</summary>

<!-- BEGIN GENERATED: class-graph -->
```mermaid
classDiagram
accTitle: QuReddy classes and field relationships
accDescr: Diamonds indicate ownership. Arrows identify enum references. A star marks a collection.
direction LR
class ARCObservation
class ARCSignature
class AccountDecoded
class AccountFacts
class AddressProfile
class AlgorithmFacts
class AlgorithmProfile
class AlgorithmSpec
class AlgorithmUse
class Asset
class AxisStatus { <<enum>> }
class Builder
class CAAProjection
class CWEInfo
class Capability { <<enum>> }
class CapabilityFormat { <<enum>> }
class CatalogCompileError
class CatalogDefinition
class CatalogModel
class CatalogReceipt
class CbomError
class CbomkitTheiaAdapter
class CertSignature
class CertificateDetails
class CertificateObservation
class CertificateParseError
class CertificateScanner
class CertificateScore
class ChainFacts
class ChainPosition
class CipherSuiteParts
class Classification
class CollectionFailure
class CollectionFailureKind { <<enum>> }
class CollectionResult
class Collector
class CollectorRegistry
class CollectorSelectionError
class ComponentRole { <<enum>> }
class Confidence { <<enum>> }
class CoverageReceipt
class CoverageState { <<enum>> }
class CryptoCatalogSnapshot
class CryptoClassificationStatus { <<enum>> }
class CryptoMetadata
class CryptoPrimitive { <<enum>> }
class DKIMAssessment
class DKIMSignature
class DNSDomainTarget
class DNSObservation
class DNSPublication
class DNSRecord
class DNSResponse
class DNSScore
class DailyRate
class DecodedAddress
class DeliveryContext
class DigestScope { <<enum>> }
class EmailDomainTarget
class EmailProfile
class EmailReceipt
class EmailScore
class EntryKind { <<enum>> }
class Evidence
class ExternalToolDependency
class FailureCategory { <<enum>> }
class Finding
class HndlExposure { <<enum>> }
class HttpExchange
class HygieneStatus { <<enum>> }
class IKEMode { <<enum>> }
class IKEParseStatus { <<enum>> }
class IKEScanner
class Identifier
class IkeExchangeMode { <<enum>> }
class IkeProbeResult
class IkeProbeState { <<enum>> }
class IkeScanAdapter
class IkeTransport { <<enum>> }
class InterpretationDisplay
class InvalidEsploraResponse
class LaunchStatus { <<enum>> }
class LegacyProtocolResult
class LocalOpenSSLBroken
class LocalOpenSSLIsLibreSSL
class LocalOpenSSLLacksGroup
class LocalOpenSSLMissing
class LocalOpenSSLTooOld
class LocalOpenSSLVersionMismatch
class LocalOpenSSLVersionUnreadable
class LoopbackResolver
class MailDelivery
class MailPolicy
class MailRecord
class MailRoute
class MailSession
class MatchStatus { <<enum>> }
class NativeSSHCollector
class NativeSuite
class NativeTLSCollector
class NistIr8547Transition
class NistLevels
class NucleiClassification
class NucleiEvent
class NucleiInfo
class ObservationType { <<enum>> }
class OpenSSLDependency
class OpenSSLInventories
class OpenSSLOutcome
class OutputFormat { <<enum>> }
class ParsedIKEResponse
class ParsedNegotiation
class PolicyHTTPSConnection
class PolicyRule
class PostmasterAssessment
class PostmasterExport
class PostmasterReport
class PostmasterVerdict
class PostureAxes
class PostureEvaluation
class PostureFacts
class PostureSignals
class PqcSupport { <<enum>> }
class ProbeAttempt
class ProbeBackend { <<enum>> }
class ProbeCandidate
class ProbeCommand
class ProbeCoverageEntry
class ProbeLimits
class ProbeOutcome { <<enum>> }
class ProbePlan
class ProbeReceipt
class ProbeResult
class ProbeRole { <<enum>> }
class ProcessOutput
class Protocol { <<enum>> }
class ProtocolEntry
class ProtocolScore
class PublicKeyAsset
class QuRating { <<enum>> }
class QuScoreResult
class QureddyError
class RRSIGDetail
class RateDefinition
class RateQuery
class Rating
class RatingAxis { <<enum>> }
class RatingVerdict { <<enum>> }
class Readiness { <<enum>> }
class RegistryIdentifier
class RenderIndex
class ReportDestinations
class RetryConfig
class RetryConfigError
class RuleCondition
class RuleField { <<enum>> }
class SSHOffer
class SSHProbeError
class SSHScanner
class SSHServerIdentity
class STSObservation
class SavedKey
class ScanCollector
class ScanInterpretation
class ScanMetadata
class ScanProvenance
class ScanResult
class ScanSource
class ScanSummary
class ScanTarget
class Scanner
class ScoreCategory { <<enum>> }
class ScoreFactor
class SelectedFiles
class SemanticSignal { <<enum>> }
class Severity { <<enum>> }
class Signature
class SignatureExposure
class SigningDNS
class SigningKey
class SourceKind { <<enum>> }
class SourceRecord
class SourceRef
class StartTLSMode { <<enum>> }
class TLSAAssociation
class TLSScanner
class TargetParseError
class Tls12KeyExchangePolicy
class ToolAdapter
class ToolPolicy { <<enum>> }
class WalletScanner
class _AlgorithmFields
class _BoundedCapture
class _Compliance
class _ComplianceData
class _Date
class _Deliverability
class _Export
class _FindingEvidence
class _Identified
class _IkeProbeFields
class _Inbox
class _InvalidSVGError
class _KexFindingFields
class _LocalOpenSSLProblem
class _Metric
class _NativeEndpointCollector
class _Offer
class _OptionalAxisContext
class _Page
class _PortlessTarget
class _Range
class _Receiver
class _ReportBuffer
class _Request
class _RootGroup
class _Row
class _Server
class _Stat
class _StaticProfile
class _Status
class _TimeQuery
class _UnsupportedSVGError
class _Verdict
class _VisibleText
class _Wire
ARCObservation *-- "*" ARCSignature
AccountFacts *-- "*" HttpExchange
AlgorithmFacts --> CryptoPrimitive
AlgorithmSpec *-- AlgorithmFacts
AlgorithmSpec *-- "*" Identifier
AlgorithmSpec *-- "*" Rating
AlgorithmSpec *-- "*" SourceRef
AlgorithmUse --> ComponentRole
Asset *-- "*" RegistryIdentifier
CatalogDefinition *-- "*" AlgorithmSpec
CatalogDefinition *-- "*" ProtocolEntry
CatalogDefinition *-- "*" SourceRecord
CatalogReceipt --> DigestScope
CertificateDetails *-- ChainPosition
CertificateObservation *-- ChainPosition
CertificateScore *-- "*" ScoreFactor
ChainFacts *-- "*" HttpExchange
ChainFacts *-- "*" Signature
Classification *-- CatalogReceipt
Classification *-- "*" Rating
Classification --> MatchStatus
Classification --> Protocol
CollectionFailure --> CollectionFailureKind
CollectionResult *-- CollectionFailure
CollectionResult *-- ScanResult
Collector --> "*" Capability
CollectorRegistry *-- "*" Collector
CoverageReceipt --> CoverageState
CoverageReceipt --> FailureCategory
CryptoCatalogSnapshot *-- "*" AlgorithmSpec
CryptoCatalogSnapshot *-- CatalogReceipt
CryptoCatalogSnapshot *-- "*" ProtocolEntry
CryptoMetadata --> CryptoClassificationStatus
DKIMSignature *-- SigningKey
DNSObservation *-- CAAProjection
DNSObservation *-- DNSPublication
DNSObservation *-- "*" RRSIGDetail
DNSObservation *-- "*" TLSAAssociation
DNSScore *-- "*" ScoreFactor
DeliveryContext *-- ARCObservation
DeliveryContext *-- MailPolicy
DeliveryContext *-- MailRoute
DeliveryContext *-- MailSession
DeliveryContext *-- ReportDestinations
EmailReceipt *-- "*" DNSRecord
EmailReceipt *-- MailDelivery
EmailReceipt *-- "*" MailDelivery
EmailReceipt *-- PostmasterReport
EmailScore *-- "*" ScoreFactor
Evidence *-- CertificateDetails
Evidence *-- DNSObservation
Evidence *-- ProbeResult
Evidence *-- "*" RegistryIdentifier
Evidence --> Confidence
Evidence --> CryptoClassificationStatus
Evidence --> FailureCategory
Evidence --> IkeExchangeMode
Evidence --> IkeProbeState
Evidence --> IkeTransport
Evidence --> ObservationType
Evidence --> ProbeRole
ExternalToolDependency --> FailureCategory
Finding *-- DKIMAssessment
Finding *-- PostmasterAssessment
Finding *-- "*" RegistryIdentifier
Finding --> Confidence
Finding --> CryptoClassificationStatus
Finding --> IkeExchangeMode
Finding --> "*" IkeExchangeMode
Finding --> IkeProbeState
Finding --> IkeTransport
Finding --> Readiness
Finding --> Severity
IkeProbeResult *-- CollectionFailure
IkeProbeResult *-- "*" Evidence
InterpretationDisplay *-- PostureEvaluation
MailDelivery *-- "*" DKIMSignature
NucleiEvent *-- NucleiInfo
NucleiInfo *-- NucleiClassification
OpenSSLDependency --> FailureCategory
OpenSSLOutcome --> LaunchStatus
ParsedIKEResponse --> IKEMode
ParsedIKEResponse --> IKEParseStatus
ParsedNegotiation --> FailureCategory
PolicyRule *-- "*" RuleCondition
PolicyRule --> Confidence
PolicyRule --> Readiness
PolicyRule --> Severity
PostmasterAssessment *-- PostmasterVerdict
PostmasterExport *-- _Compliance
PostmasterExport *-- "*" _Page
PostmasterExport *-- _Request
PostmasterReport *-- "*" DailyRate
PostmasterReport *-- RateQuery
PostureAxes --> AxisStatus
PostureAxes --> PqcSupport
PostureFacts --> AxisStatus
PostureFacts --> HndlExposure
PostureFacts --> HygieneStatus
PostureFacts --> PqcSupport
PostureSignals --> AxisStatus
PostureSignals --> "*" SemanticSignal
ProbeAttempt --> ProbeBackend
ProbeAttempt --> ProbeOutcome
ProbeCandidate --> ProbeBackend
ProbeCoverageEntry *-- "*" ProbeAttempt
ProbeCoverageEntry --> ProbeOutcome
ProbePlan *-- CatalogReceipt
ProbePlan *-- "*" ProbeCandidate
ProbePlan *-- ProbeLimits
ProbeReceipt *-- "*" ProbeCoverageEntry
ProbeReceipt *-- ProbePlan
ProbeResult *-- ProbeCommand
ProbeResult --> FailureCategory
ProtocolEntry *-- "*" AlgorithmUse
ProtocolEntry *-- "*" Identifier
ProtocolEntry *-- "*" Rating
ProtocolEntry --> EntryKind
ProtocolEntry --> Protocol
ProtocolScore *-- "*" ScoreFactor
QuScoreResult *-- "*" ScoreFactor
RateQuery *-- RateDefinition
Rating *-- "*" SourceRef
Rating --> RatingAxis
Rating --> RatingVerdict
RenderIndex *-- Asset
RenderIndex *-- Evidence
RenderIndex *-- Finding
RenderIndex *-- ScanResult
RetryConfig --> "*" FailureCategory
RuleCondition --> FailureCategory
RuleCondition --> "*" FailureCategory
RuleCondition --> ObservationType
RuleCondition --> ProbeRole
RuleCondition --> RuleField
SSHOffer *-- SSHServerIdentity
SavedKey *-- SigningKey
ScanInterpretation *-- InterpretationDisplay
ScanInterpretation *-- PostureAxes
ScanInterpretation --> HndlExposure
ScanInterpretation --> HygieneStatus
ScanInterpretation --> Readiness
ScanMetadata *-- ScanProvenance
ScanResult *-- "*" Asset
ScanResult *-- "*" CoverageReceipt
ScanResult *-- "*" Evidence
ScanResult *-- "*" Finding
ScanResult *-- ScanMetadata
ScanResult *-- ScanSummary
ScanSource --> SourceKind
ScanSummary *-- EmailScore
ScanSummary *-- NistLevels
ScanSummary *-- ScanInterpretation
ScanSummary *-- "*" SignatureExposure
ScanSummary --> FailureCategory
ScanSummary --> Readiness
ScanSummary --> Severity
ScanTarget --> StartTLSMode
ScoreFactor --> ScoreCategory
SelectedFiles --> "*" OutputFormat
SignatureExposure *-- _Status
ToolAdapter --> "*" Capability
_Compliance *-- _ComplianceData
_ComplianceData *-- _Deliverability
_ComplianceData *-- "*" _Row
_ComplianceData *-- _Verdict
_Deliverability *-- _Status
_FindingEvidence --> Confidence
_IkeProbeFields --> IkeExchangeMode
_IkeProbeFields --> IkeProbeState
_IkeProbeFields --> IkeTransport
_KexFindingFields --> Confidence
_OptionalAxisContext *-- Asset
_OptionalAxisContext *-- ScanTarget
_OptionalAxisContext *-- TLSScanner
_Page *-- "*" _Stat
_Range *-- _Date
_Request *-- "*" _Metric
_Request *-- _TimeQuery
_Row *-- _Status
_Stat *-- _Date
_TimeQuery *-- "*" _Date
_TimeQuery *-- "*" _Range
_Verdict *-- _Status
```
<!-- END GENERATED: class-graph -->

</details>

## Regenerate the catalog

After changing a model, regenerate the table and graph from the repository
root and check that the saved sections match the source.

```bash
uv run --locked python scripts/gen_data_model.py --write
uv run --locked python scripts/gen_data_model.py --check
```

The unit suite also runs `--check`. Commit the updated table and class
graph alongside the model changes.

[Result tree](../architecture/data-model.md#2-the-result-tree) · [JSON fields](json-schema.md)
