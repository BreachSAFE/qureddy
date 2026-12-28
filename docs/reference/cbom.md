# CycloneDX 1.7 CBOM reference

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Reference](README.md)

[![Diátaxis reference](https://img.shields.io/badge/Di%C3%A1taxis-reference-1f6feb?style=flat-square)](https://diataxis.fr/reference/)

`--format cbom` emits a CycloneDX 1.7 JSON Cryptography Bill of Materials
(CBOM). QuReddy's final-byte conformance is pinned to CycloneDX 1.7.2 assets;
that conformance revision does not change the document's `specVersion` from
`1.7`. The document contains cryptographic assets that QuReddy positively
observed, scanner and collector provenance, scan status, and an endpoint
relationship graph.

## Contents

1. [Interoperability](#1-interoperability)
2. [Document identity](#2-document-identity)
3. [Metadata](#3-metadata)
4. [Endpoint root](#4-endpoint-root)
5. [Tool provenance](#5-tool-provenance)
6. [Cryptographic assets](#6-cryptographic-assets)
7. [Findings, evidence, and verdicts](#7-findings-evidence-and-verdicts)
8. [Relationships](#8-relationships)
9. [Scan status](#9-scan-status)
10. [Stable references and volatile fields](#10-stable-references-and-volatile-fields)
11. [Positive observation rule](#11-positive-observation-rule)
12. [Certificate fields](#12-certificate-fields)
13. [Reproducibility](#13-reproducibility)
14. [Validation contract](#14-validation-contract)
15. [Evidence limits](#15-evidence-limits)
16. [Related documentation](#16-related-documentation)

## 1. Interoperability

The document is native CycloneDX throughout (see
[CBOM design](../explanation/cbom-design.md)):

1. Crypto inventory. Observed algorithms, protocols, and the certificate are
   real CycloneDX `components` with native `cryptoProperties`
   (`algorithmProperties`/`protocolProperties`/`certificateProperties`) and a
   native `provides` graph. CycloneDX 1.7 parsers can read this layer, and
   crypto-aware consumers such as IBM CBOMkit or Dependency-Track can interpret
   its crypto properties and post-quantum posture. No CVE identifier is required.
2. Findings and evidence, also native (0.2.23, #287). Each observation is attached
   to the asset it describes as `component.evidence.occurrences`; each finding is a
   top-level `annotation` whose `subjects` link to that asset, carrying the title and
   full description (including standards citations); each finding's machine verdict
   (readiness, severity, rule id) is a queryable `qureddy:`-namespaced property on the
   subject component.
3. A small `qureddy:`-namespaced `metadata.properties` layer for scan, target, and
   tool provenance only.

Consequences: the document uses CycloneDX 1.7 structures for the inventory,
evidence occurrences, and annotations; a QuReddy-aware consumer such as Qurum
additionally reads the verdict properties as fields rather than parsing prose.
`properties`/`annotations`/`occurrences` are valid CycloneDX structures; the
`qureddy:` fields add producer-specific verdict and provenance data. Because
`cryptoProperties` is CycloneDX 1.6+ and this document is 1.7,
tooling pinned to 1.6 or earlier will not accept it. The full scan report is also
available in `--format json`; Prowler and TAO consume that report
(`qureddy.scan.v1`), not the CBOM.

Earlier releases (through 0.2.22) instead carried findings and evidence as flat
`qureddy:finding.NN.*` / `qureddy:evidence.NN.*` `metadata.properties`; 0.2.23 replaced
that with the native structures above (#287), so a consumer that keyed on those flat
property names must migrate to the annotations, occurrences, and verdict properties.

## 2. Document identity

| Field | Value |
| --- | --- |
| `bomFormat` | `CycloneDX` |
| `specVersion` | `1.7` |
| `$schema` | `http://cyclonedx.org/schema/bom-1.7.schema.json` |
| `version` | CycloneDX document revision, currently `1` |

The final JSON bytes, not an intermediate Python model, are the output
contract.

## 3. Metadata

`metadata` contains:

- a generated UTC timestamp;
- the remote endpoint as `metadata.component`;
- QuReddy and any usable local collector under
  `metadata.tools.components`;
- QuReddy scan status properties.

The metadata component is the graph root. It is not duplicated in
`components`.

Three optional metadata properties record measured key exchange categories.
`qureddy:scan.nist.negotiated`, `qureddy:scan.nist.best_offered`, and
`qureddy:scan.nist.floor` use the [JSON summary definitions](json-schema.md#10-summary).
Unknown values are omitted. Category zero is retained.

For a primary TLS, SSH, certificate or email assessment with contributions,
`qureddy:scan.quscore_factors` contains the JSON `factors` array in an object.
Match each non-null `source` to the occurrence’s `evidence_id` (for example,
`evidence/0001`). A contribution without a source keeps `null`. Direct DNS
uses `qureddy:dns.policy_factors` with the original evidence IDs.

When an email scan has a separate DNS assessment, `qureddy:scan.quscore`
keeps the primary grade. Parse the JSON string in `qureddy:email.policy_score`
for the DNS grade, factors and their sources. Match each factor’s `source`
to a `qureddy:email.evidence/NNNN.id` in the same document. The corresponding
`.dns` property contains the recorded observation. DNS points do not add to
a delivery grade.

TLS protocol components record `qureddy:transport_mode` as `direct` or the
upgrade mode. Only upgraded connections include `qureddy:starttls_mode`.
IKE transform references stay within their observed IKE version. Only
IKEv2 protocol components use the native `ikev2TransformTypes` field.

## 4. Endpoint root

The endpoint root has:

| Field | Contract |
| --- | --- |
| `type` | `application` |
| `name` | normalized `host:port` |
| `bom-ref` | `endpoint` |

`application` represents the observed remote endpoint in the CycloneDX
component model. QuReddy does not infer a remote product name, version, vendor,
package, or implementation.

## 5. Tool provenance

QuReddy appears as:

```text
bom-ref: tool/qureddy
type: application
name: qureddy
version: installed scanner version
```

A usable local OpenSSL collector appears as:

```text
bom-ref: tool/openssl
type: application
name: openssl
version: observed local version
property: qureddy:collector.role=local-probe-runtime
```

OpenSSL is omitted when the local capability check fails. The collector is
tool provenance, not a component supplied by or depended on by the endpoint.
SSH CBOMs contain QuReddy tool provenance and no OpenSSL tool.

IKE CBOMs identify stock `ike-scan` as an external-tool adapter, including its
observed version and its resolved path outside deterministic mode. The executable
is collector provenance, not software supplied by the endpoint.

## 6. Cryptographic assets

Observed assets use CycloneDX component type `cryptographic-asset`.

Beyond their `cryptoProperties`, asset components also carry the observations and
verdict that concern them, in native CycloneDX fields:

- `evidence.occurrences` — one entry per probe observation of the asset, with the
  probe provenance in the occurrence `additionalContext` string.
- `qureddy:observation` component `property` — the strongest observation type seen
  for the asset (`negotiated`, `offered`, or `observed`).
- [Finding-scoped properties](#finding-scoped-verdict-properties) associate
  each verdict and its evidence IDs with the subject component.

Findings themselves are top-level `annotations` that link back to the asset by
`bom-ref`. See [findings, evidence, and verdicts](#7-findings-evidence-and-verdicts).

### Algorithms

Each unique positively observed cipher, integrity/MAC, key exchange, or
certificate signature algorithm becomes a component with:

```text
bom-ref: crypto/algorithm/<lowercase-observed-name>
cryptoProperties.assetType: algorithm
```

Classical certificate signatures with a verified signer key size append
`/signer-<bits>` to the algorithm reference. For example, two certificates
using `sha256WithRSAEncryption` with verified 2048-bit signers share
`crypto/algorithm/sha256withrsaencryption/signer-2048`. A different signer
size or an unknown size cannot inherit that component's strength.

The signature used by the live TLS CertificateVerify message is a separate
algorithm observation from the CA signature over the leaf certificate. It
carries `qureddy:signature.role=tls.handshake.certificate_verify` and the
reported hash in `qureddy:signature.hash`.

Certificate links use CycloneDX 1.7 `certificateProperties.relatedCryptographicAssets`
with `type=algorithm` for the issuer signature and `type=publicKey` for the subject key.
The deprecated `signatureAlgorithmRef` and `subjectPublicKeyRef` aliases remain during
the pinned serializer transition; consumers should prefer the native array.

Key-exchange algorithms use the CycloneDX 1.7 `algorithmProperties.ellipticCurve`
registry identifier. The deprecated `curve` alias remains only for the same transition.

### Security levels and identifiers

`classicalSecurityLevel` is a classical-work-factor estimate in bits; it is not a
PQC category and it is not a claim about resistance to Shor's algorithm.
`nistQuantumSecurityLevel` is the separate NIST category field. QuReddy emits
the latter only when the observed algorithm has a reviewed NIST category, and
uses `0` for a known classical algorithm that meets none of those categories.
An unreviewed or off-table value is omitted rather than interpolated.

The classical-level convention is source-specific and is recorded in the
classifier comments: NIST SP 800-57 Part 1 Rev. 5 Table 2 supplies the listed
AES/3DES and standard NIST-curve values; RFC 7748 sections 1 and 7 supply the
Curve25519/Curve448 values of 128/224 bits; RFC 4253 and RFC 4344 supply the
reviewed SSH cipher key lengths. QuReddy uses the subject key size for the
issuer signature only when it verifies a self-signature. For example, an EC
leaf signed by an RSA issuer tells you nothing about the issuer's RSA key size.

When a registry Object Identifier is known for an algorithm, it belongs at
`component.cryptoProperties.oid`, as defined by CycloneDX 1.7. It is not placed
inside `algorithmProperties`; composite suites and constructions without one
unambiguous OID remain without an OID.

#### NIST IR 8547 transition properties

For a standalone, observed public-key algorithm whose family and measured
classical strength match [NIST IR 8547](https://doi.org/10.6028/NIST.IR.8547) Table 2 (digital signatures) or Table 4
(key establishment), QuReddy adds source-qualified producer properties to the
algorithm component. These are properties, not new CycloneDX native fields:

| Property | Meaning |
| --- | --- |
| `qureddy:nist.ir8547.transition` | The source schedule `deprecated-after-2030;disallowed-after-2035`; it is not a current status or a blanket organizational deadline. |
| `qureddy:nist.ir8547.family` | The matched source family, such as `ECDSA`, `EdDSA`, `RSA`, `ECDH-MQV`, or `DH-MQV`. |
| `qureddy:nist.ir8547.minimum_classical_security` | The table-row threshold used for the match, in bits. |
| `qureddy:nist.ir8547.source` / `source_release` / `source_locator` | The final NIST publication, release date, and table locator. |
| `qureddy:nist.ir8547.source_status` | `final`. |
| `qureddy:nist.ir8547.scope` | `NIST standards and guidelines; quantum-vulnerable public-key algorithms`. |

The final report says the 2030–2035 window applies under NIST standards and
guidelines to the listed quantum-vulnerable public-key families at their stated
strength thresholds. It also describes earlier, separate federal deadlines and
states that migration timelines vary by use case. QuReddy therefore does not
emit `approved`, `pqc-approved`, a current status, or a transition property for
a hybrid, an unmeasured RSA/DH strength, or an algorithm outside those tables.
The final publication supersedes the [initial public draft](https://doi.org/10.6028/NIST.IR.8547.ipd);
that historical draft caveat is kept in this reference rather than repeated on every component.

### Ephemeral key material

When OpenSSL reports a temporary public-key size, the CBOM links native
CycloneDX related cryptographic material to the negotiated algorithm:

```text
bom-ref: crypto/related-material/tls-ephemeral-<lowercase-group>
cryptoProperties.assetType: related-crypto-material
relatedCryptoMaterialProperties.type: public-key
relatedCryptoMaterialProperties.algorithmRef: crypto/algorithm/<lowercase-group>
relatedCryptoMaterialProperties.size: <observed-bits>
relatedCryptoMaterialProperties.state: active
```

The public key value is never captured or emitted.

### Protocols

Each unique observed protocol and version becomes a component with:

```text
bom-ref: crypto/protocol/<protocol>-<lowercase-version>
cryptoProperties.assetType: protocol
```

TLS protocol components include the registered cipher-suite records, whose
`algorithms` references point to separately emitted key-exchange,
authentication, bulk-cipher, and digest assets. A packed suite is not emitted
as a symmetric algorithm component. Unknown suites remain opaque and are
retained as observed assets. Completed negative legacy checks are instead
carried on the endpoint as `qureddy:protocol.not_offered`; they never become
`provides` edges.

SSH produces a protocol component for SSH 2.0. Each key exchange advertised
in KEXINIT becomes an algorithm component with `qureddy:observation=offered`.
The name comes from [the evidence algorithm](json-schema.md#7-evidence).
An offer leaves the selected exchange unknown. SSH also records each offered
compression method separately. `none` means no compression, while an
unrecognized name remains unknown.

IKE produces protocol components for the responder modes observed by stock
`ike-scan` and links tool-reported transform algorithms to the endpoint graph.

### Certificate

For a parsed leaf from a TLS probe or a
[verified SMTP connection](cli.md#smtp-server-targets), look for this component.

```text
bom-ref: crypto/certificate/leaf
cryptoProperties.assetType: certificate
```

Additional certificates observed on the wire use
`crypto/certificate/chain-N` with the wire index. Offline certificates use
`crypto/certificate/<role>-<source_id>`. The [source ID](json-schema.md#7-evidence)
distinguishes files and PEM blocks. See [certificate fields](#12-certificate-fields)
for the details preserved when rebuilding a CBOM.

### Illustrative capture: breachsafe.io

An illustrative excerpt from a real `qureddy scan tls breachsafe.io --format cbom` run. It
shows a leaf certificate asset and a negotiated hybrid post-quantum key exchange
(`X25519MLKEM768`). Volatile fields (`serialNumber`, `notValidBefore`/`notValidAfter`,
`issuerName`) vary per scan as the certificate rotates; treat them as examples, not fixed values.

```json
{
  "bom-ref": "crypto/certificate/leaf",
  "cryptoProperties": {
    "assetType": "certificate",
    "certificateProperties": {
      "certificateFormat": "X.509",
      "subjectName": "CN=breachsafe.io",
      "signatureAlgorithmRef": "crypto/algorithm/sha256withrsaencryption",
      "subjectPublicKeyRef": "crypto/algorithm/rsa-2048",
      "serialNumber": "<varies per certificate>"
    }
  },
  "name": "CN=breachsafe.io",
  "type": "cryptographic-asset"
}
```

```json
{
  "bom-ref": "crypto/algorithm/x25519mlkem768",
  "cryptoProperties": {
    "algorithmProperties": {
      "primitive": "combiner",
      "parameterSetIdentifier": "ML-KEM-768",
      "nistQuantumSecurityLevel": 3,
      "cryptoFunctions": ["decapsulate", "encapsulate", "keygen"]
    },
    "assetType": "algorithm"
  },
  "name": "X25519MLKEM768",
  "properties": [
    { "name": "qureddy:observation", "value": "negotiated" }
  ],
  "type": "cryptographic-asset"
}
```

The `negotiated` observation records the hybrid group on one connection.
Read the other findings separately for accepted classical alternatives and
the certificate-chain signature.

## 7. Findings, evidence, and verdicts

Since 0.2.23 (#287) QuReddy's interpretation and provenance ride in native
CycloneDX structures rather than a flat `qureddy:` property namespace.

```mermaid
flowchart TD
    accTitle: Tracing a CBOM finding to an observation
    accDescr: An annotation identifies a component by its subject reference. Match the evidence ID in the finding properties to the occurrence context on that component.
    Annotation["Finding annotation"]:::focus -->|subjects| Component["Component by bom-ref"]
    Component -->|properties| Verdict["Verdict for this finding"]
    Component -->|evidence.occurrences| Context["Occurrence context"]
    Verdict -->|Cited evidence ID| Match["Matching observation"]:::result
    Context -->|Recorded evidence ID| Match
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

### Evidence as occurrences

Each observation is attached to the crypto asset it describes as a
`component.evidence.occurrences` entry. The probe provenance — observation type,
role, expected group, return code, the full `command_sha256`, duration, and the
co-observed `confidence` and `cipher_suite` (#326) — rides in the occurrence
`additionalContext` string as strict `key=value` pairs. The complete field grammar
is enumerated in
[occurrence provenance](cbom-occurrence-provenance.md).

### Findings as annotations

Each finding is a top-level CycloneDX `annotation`:

| Field | Contract |
| --- | --- |
| `subjects` | `bom-ref` of the crypto asset the finding concerns |
| `annotator` | Inline application named `qureddy`. Only the tool in `metadata.tools` declares `tool/qureddy`. |
| `timestamp` | the real scan completion time (`completed_at`); pinned to `1970-01-01T00:00:00+00:00` under `--deterministic` |
| `text` | the finding ID/hash, rule, title, description, readiness, severity, runtime, evidence IDs, confidence, failure category when present, and standards citations |

Annotation `bom-ref` values use the stable finding hash, and every `subjects` entry resolves to a
component in the document. Both are enforced by the semantic checks
([validation contract](#14-validation-contract)).

### Finding-scoped verdict properties

Each finding's machine verdict rides on its subject component as properties scoped by the stable
finding hash, for example `qureddy:finding.<hash>.readiness`,
`qureddy:finding.<hash>.severity`, `qureddy:finding.<hash>.rule_id`,
`qureddy:finding.<hash>.runtime`, and one `qureddy:finding.<hash>.evidence_id` per cited
evidence record. This prevents incompatible assessments from being merged onto a deduplicated
algorithm asset (#1243) while keeping runtime and evidence traceability queryable (#1164).
If several findings share a hash, the first uses the hash alone. Subsequent
keys append `-01`, `-02` and so on. Intrinsic asset properties remain separate
from finding assessments.

### Run-level provenance

Scan and target provenance stay in `metadata.properties`. Every emitted key is
concrete and named below; none is a wildcard a consumer has to guess. Keys marked
per-run are omitted under `--deterministic` so the document is content-addressable.

| `metadata.properties` key | Presence | Value |
| --- | --- | --- |
| `qureddy:scan.scanner_name` | always | Scanner name, such as `email`, `tls` or `cert` |
| `qureddy:scan.status` | always | `completed` or the top-level failure category (see [scan status](#9-scan-status)) |
| `qureddy:scan.readiness` | always | run-level readiness verdict |
| `qureddy:scan.nist_quantum_security_level` | one per category, when established | Distinct [levels](../quscore.md#2-nist-categories-and-quscore) from key exchange, certificate signatures, SSH host keys and wallet signatures. `0` denotes known classical evidence |
| `qureddy:scan.nist_quantum_security_level_max` | when established | Largest reported level across those algorithms. Omitted when none is known |
| `qureddy:scan.effective_readiness` | when interpretation is present | legacy interpretation readiness |
| `qureddy:scan.hndl_exposure` | when interpretation is present | `protected`, `protected_defeasible`, `at_risk`, or `unknown` |
| `qureddy:scan.hygiene_status` | when interpretation is present | `ok`, `action_needed`, `weak`, or `unknown` |
| `qureddy:scan.headline` | when interpretation is present | human-readable evidence-derived interpretation |
| `qureddy:scan.recommended_action` | when interpretation is present | advisory next action for operators |
| `qureddy:scan.display.overall_status` | when interpretation is present | CISO-facing overall status |
| `qureddy:scan.display.quantum_protection` | when interpretation is present | CISO-facing PQC protection summary |
| `qureddy:scan.display.future_quantum_risk` | when interpretation is present | CISO-facing HNDL/downgrade summary |
| `qureddy:scan.display.current_hygiene` | when interpretation is present | CISO-facing hardening summary |
| `qureddy:scan.display.evaluation` | when interpretation is present | Canonical protocol-neutral CISO assessment |
| `qureddy:scan.display.evaluation.hndl_risk` | when interpretation is present | Explicit HNDL risk statement |
| `qureddy:scan.display.evaluation.protection` | when interpretation is present | Observed PQC protection level |
| `qureddy:scan.display.evaluation.hardening` | when interpretation is present | Present-day hardening conclusion |
| `qureddy:scan.display.evaluation.recommended_action` | when interpretation is present | Evidence-backed next action |
| `qureddy:scan.display.evaluation.observed_facts` | when observations exist | Adapter facts joined with ` \| ` |
| `qureddy:scan.finding_count` | always | number of findings in the scan (#309) |
| `qureddy:scan.highest_severity` | when at least one finding has a severity | the highest finding severity in the scan (#309) |
| `qureddy:scan.failure_category` | on typed failure | canonical failure category |
| `qureddy:scan.coverage` | per collector receipt | Collector, runtime, scope, state and reason. Attempted TLS legacy sweeps include `duration_ms` outside deterministic mode. |
| `qureddy:ike.<mode>.*` | IKE scans | typed mode, transport, canonical probe state, attempt, return code, and path-free probe identity; duration is omitted in reproducible output |
| `qureddy:scan.protocol_identifiers` | when recorded | Namespaced identifiers preserved from the endpoint asset or evidence; values use `namespace:value` and are joined with `\|` |
| `qureddy:scan.id` | per-run | unique scan id |
| `qureddy:scan.total_attempts` | per-run | probe attempts including transient retries and one attempt per legacy protocol sweep per runtime |
| `qureddy:scan.duration_ms` | per-run TLS | elapsed wall time in milliseconds |
| `qureddy:scan.started_at` | per-run | ISO 8601 scan start time |
| `qureddy:scan.completed_at` | per-run | ISO 8601 scan completion time |
| `qureddy:target.original_input` | always | target exactly as given on the command line |
| `qureddy:target.host` | always | Host or source recorded on the target |
| `qureddy:target.port` | when present | Endpoint port, including an explicit SMTP server's port |
| `qureddy:target.scheme` | always | Target scheme. SMTP server checks use `email` |
| `qureddy:target.locator` | always | Normalized locator, such as `smtp://host:587` or `smtps://host:465` |
| `qureddy:target.starttls_mode` | when an upgrade is requested | Requested mode, such as `smtp`, even if the upgrade failed. Absent for implicit TLS |
| `qureddy:target.subject` | wallet targets | canonical wallet subject under assessment |
| `qureddy:target.sni` | when SNI is set | Server Name Indication used for the TLS probe |

Wallet scans also preserve the canonical account facts on the endpoint component:
`qureddy:wallet.subject`, `qureddy:wallet.scheme`, `qureddy:wallet.chain`, `qureddy:wallet.network`,
`qureddy:wallet.address_type`, and `qureddy:wallet.address_encoding` when observed (#1007).

Local OpenSSL collector provenance rides on the `tool/openssl` tool component (see
[tool provenance](#5-tool-provenance)), not on `metadata.properties`, and is
absent from SSH CBOMs and from any scan where the OpenSSL capability check failed:

| `tool/openssl` property | Presence | Value |
| --- | --- | --- |
| `qureddy:collector.role` | when the OpenSSL collector is present | always `local-probe-runtime` |
| `qureddy:openssl.supports_tls13_groups` | when the collector checked TLS groups | `true` or `false` |
| `qureddy:openssl.supports_x25519mlkem768` | when the collector checked TLS groups | `true` or `false` |
| `qureddy:openssl.path` | when the collector is present, per-run | executable basename only; absolute local paths are never emitted (#1230) |

Releases through 0.2.22 instead carried findings and evidence as flat
`qureddy:finding.NN.*` / `qureddy:evidence.NN.*` `metadata.properties`; a consumer
that keyed on those names must migrate to the annotations, occurrences, and verdict
properties above.

## 8. Relationships

The endpoint dependency entry uses `provides` to reference each positively
observed algorithm, protocol, and certificate:

```json
{
  "ref": "endpoint",
  "provides": [
    "crypto/algorithm/example",
    "crypto/protocol/ssh-2.0"
  ]
}
```

References are sorted and unique. QuReddy does not emit an endpoint
`dependsOn` edge to the local OpenSSL collector.

## 9. Scan status

CycloneDX metadata properties preserve the execution state:

| Property | Presence | Meaning |
| --- | --- | --- |
| `qureddy:scan.status` | always | `completed` or the top-level failure category |
| `qureddy:scan.failure_category` | on typed failure | Canonical failure category |
| `qureddy:scan.coverage` | per collector receipt | JSON object with collector, runtime, scope, state, and reason |

A schema-valid sparse CBOM is not proof of a successful scan. Consumers must
read these properties and preserve failure or unknown states.

## 10. Stable references and volatile fields

The endpoint and component `bom-ref` values are deterministic for the same
observations. Component and relationship order is deterministic.

CycloneDX requires run-level identity and time fields that change:

- top-level `serialNumber`;
- `metadata.timestamp`;
- each finding annotation `timestamp` (the real scan completion time).

Conformance tests normalize those fields before comparing repeated renders. All
remaining bytes must be identical for the same fixture.

## 11. Positive observation rule

CBOM inventory includes evidence with observation type:

```text
negotiated
offered
observed
```

`inferred` and `not_testable` evidence does not create cryptographic asset
components. Missing evidence remains missing instead of becoming a favorable
asset claim.

## 12. Certificate fields

The leaf certificate component may contain:

- subject name;
- issuer name;
- X.509 format;
- validity start and end times when the OpenSSL date text parses;
- certificate serial number;
- a reference to the observed CA/issuer signature algorithm (`signatureAlgorithmRef`);
- a reference to the certificate's own subject public key (`subjectPublicKeyRef`), a
  cryptographic-asset component naming the key algorithm and size (for example `RSA-2048`
  or `EC-256`) with its classical security strength and readiness verdict. The reference is
  omitted when the subject key algorithm cannot be classified.
- the namespaced property `qureddy:issuer.keyid` when the X.509 Authority Key Identifier
  extension is present, so same-name issuers can be distinguished without changing the
  schema-closed `certificateProperties` object.

The component does not establish:

- certificate path or trust;
- hostname validation;
- revocation status;
- private key possession.

Self-signed classification in QuReddy evidence requires signature verification;
subject and issuer string equality alone is not accepted as proof.

The component also carries the QuReddy extension property
`qureddy:certificate.is_self_signed`. Its string value is `true` when verification
completed successfully, `false` when verification completed and rejected the
self-signature, and `unknown` when verification was unavailable (for example, a
timeout). This namespaced property preserves the tri-state observation without
adding a non-CycloneDX field to the schema-closed `certificateProperties` object.

When available, the certificate also carries `qureddy:pubkey.sha256`, the SHA-256
digest of the DER SubjectPublicKeyInfo. This permits key-reuse searches across
certificates without placing non-standard data in `certificateProperties`.

**Rebuilding from saved JSON.** Both direct export and replay use the
certificate details in [scan evidence](json-schema.md#7-evidence). The certificate,
subject key and issuer signature keep their component references, evidence
occurrences, finding subjects and endpoint links. The serial number and
available validity dates also survive replay.

When captured, the public certificate travels in the component property
`qureddy:certificate.pem`. Its DER SHA-256 digest is the native
`certificateProperties.fingerprint`. Direct and rebuilt components retain
`qureddy:pubkey.sha256` and the available `qureddy:issuer.keyid`.
For files, `qureddy:certificate.source` contains the path digest and
block suffix from `source_id`. The original scan target may still name
a local path. Repeated certificates retain separate occurrence references.

## 13. Reproducibility

By default the CBOM carries per-run identity (a CycloneDX `serialNumber` and
`metadata.timestamp`, each finding annotation `timestamp`, plus `qureddy:scan.id`
and the scan start/finish times), so two runs of the same scan produce different
bytes. Pass `--deterministic` to omit those fields and pin every annotation
`timestamp` to the Unix epoch (`1970-01-01T00:00:00+00:00`): the same observed
crypto then yields byte- and digest-identical output for content addressing. The
crypto inventory, ordering, and values are identical either way.

## 14. Validation contract

QuReddy runs the semantic checks on every document it emits, at runtime, before
writing any bytes. Two heavier layers validate the generator in CI rather than
per document:

1. the official CycloneDX 1.7.2 JSON schemas pinned by commit and SHA-256 (CI conformance);
2. `cyclonedx-cli` 0.33.1 from a checksum-verified release asset (CI conformance);
3. QuReddy semantic checks (runtime, every document).

Layers 1 and 2 gate the release over the generator and its fixture matrix; they
are not a per-document runtime step (`cyclonedx-cli` is an external binary). The
runtime semantic checks reject:

- a `specVersion` other than exactly `1.7`;
- duplicate `bom-ref` values, including duplicate annotation `bom-ref` values;
- dangling `dependsOn`/`provides`, `signatureAlgorithmRef`, and cipher-suite
  algorithm references;
- an annotation `subjects` entry that does not resolve to a component in the
  document;
- secret-like fields or material.

The fixture matrix contains positive and negative cases with provenance
sidecars. The installed console canary validates successful and failed scan
bytes and render determinism.

## 15. Evidence limits

The CBOM is an observation artifact for one target and one scan. It is not:

- a complete host, application, source, binary, key, or certificate inventory;
- remote software identification;
- proof of certificate trust or revocation;
- proof of FIPS validation;
- a compliance conclusion;
- proof of IKE peer authentication, IKE_AUTH, Child-SA creation, or an installed SA;
- a claim about algorithms that the endpoint did not expose to the probe.

Interpret CBOM entries as observations from the selected collector. The output does
not establish complete inventory, remote implementation identity, certificate trust,
or revocation status.

## 16. Related documentation

- [Generate and validate a CBOM](../how-to/generate-a-cbom.md)
- [CBOM conformance gate](../contributors/cbom-conformance.md)
- [JSON output](json-schema.md)
- [Failure categories](failure-categories.md)
