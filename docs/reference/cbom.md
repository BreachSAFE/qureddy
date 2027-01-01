# CycloneDX 1.7 CBOM reference

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Reference](README.md)

`--format cbom` emits one CycloneDX 1.7 JSON Cryptography Bill of Materials
(CBOM). This reference covers QuReddy’s [projection of a scan result](../concepts/cbom-design.md).
Directory and image scans return [Theia’s CBOM](cli/artifacts.md#directory-input) directly.

## Contents

1. [Interoperability](#1-interoperability)
2. [Document identity](#2-document-identity)
3. [Metadata](#3-metadata)
   - [DNS and email evidence](#dns-and-email-evidence)
4. [Endpoint root](#4-endpoint-root)
5. [Tool provenance](#5-tool-provenance)
6. [Cryptographic assets](#6-cryptographic-assets)
   - [Algorithms](#algorithms)
   - [Security levels and identifiers](#security-levels-and-identifiers)
     - [NIST guidance by operation](#nist-guidance-by-operation)
   - [Ephemeral key material](#ephemeral-key-material)
   - [Protocols](#protocols)
   - [Certificate](#certificate)
   - [Illustrative capture](#illustrative-capture-breachsafeio)
7. [Findings, evidence, and verdicts](#7-findings-evidence-and-verdicts)
   - [Evidence as occurrences](#evidence-as-occurrences)
   - [Findings as annotations](#findings-as-annotations)
   - [Finding-scoped verdict properties](#finding-scoped-verdict-properties)
   - [Run-level provenance](#run-level-provenance)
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

Read the document in three passes.

1. Check `metadata.component` for the report subject and
   `metadata.properties` for [scan status and coverage](#9-scan-status).
2. Follow the root’s `provides` references to the cryptographic inventory.
   Read `cryptoProperties.assetType` to distinguish algorithms, protocols,
   certificates and related material. Treat absent `components` as an empty
   inventory. The root can still carry evidence and findings.
3. Resolve each annotation’s `subjects` against the root and `components[]`.
   Its [finding key](#finding-scoped-verdict-properties) selects the
   machine-readable verdict on that subject. Search **all** occurrences
   for the cited evidence references.

Read repeated properties as a list of name and value pairs. Converting
the entire list to a dictionary loses coverage receipts, NIST levels
and findings with multiple evidence references. The [JSON scan report](json-schema.md)
preserves the original evidence records and probe results.

## 2. Document identity

| Field | Value |
| --- | --- |
| `bomFormat` | `CycloneDX` |
| `specVersion` | `1.7` |
| `$schema` | `http://cyclonedx.org/schema/bom-1.7.schema.json` |
| `version` | CycloneDX document revision, currently `1` |

QuReddy validates the final document against its own semantic rules.
[Conformance checks](#14-validation-contract) verify the schema files against the
[conformance manifest](../../tests/conformance/manifest.json).

## 3. Metadata

`metadata.component` is the graph root. It appears once, outside
`components[]`. `metadata.tools.components` identifies the scanner
and usable local collectors. `metadata.timestamp` records document
generation time unless [deterministic output](#13-reproducibility) is
selected.

Read `qureddy:scan.quscore_method` and `qureddy:scan.quscore_scope`
alongside `qureddy:scan.quscore` and `qureddy:scan.quscore_rating`.
The [archived PostgreSQL CBOM](../samples/tls/postgres-after.cdx.json)
records **795 (A)** with `endpoint` scope under the earlier method. Its
[five factors](starttls-profiles.md#32-postgresql-comparison) total
495 points above the 300-point base.

Check `qureddy:scan.quscore_status` before interpreting a missing value.
DNS reports with at least one measured control retain a numeric score.
Partial DNS results use `provisional` and omit the letter. A provisional
[mail policy](../masterclasses/email-security.md#4-check-published-policy)
can retain its subtotal while omitting the letter rating.

Three optional metadata properties record measured key exchange categories.
`qureddy:scan.nist.negotiated`, `qureddy:scan.nist.best_offered`, and
`qureddy:scan.nist.floor` use the [JSON summary definitions](json-schema.md#10-summary).
Unknown values are omitted. Category zero is retained.

For a primary assessment with factors outside standalone DNS,
`qureddy:scan.quscore_factors` contains a JSON object with a `factors`
array. Each non-null `source` is a [CBOM evidence reference](#evidence-as-occurrences)
such as `evidence/0001`. The optional `qureddy:scan.signature_exposure`
JSON array uses the same references in `evidence_id`.

For scored TLS scans, `qureddy:scan.quscore_protocol` and
`qureddy:scan.quscore_protection` describe the transport identified by
the cipher factor. An offer alone leaves protection undetermined.
`qureddy:scan.quscore_fallback` records whether the endpoint accepted a
classical alternative. A rejected control covers only the group tested.
`qureddy:scan.quscore_fallback_status` distinguishes confirmed acceptance,
control rejection and an inconclusive check. When available,
`qureddy:scan.quscore_fallback_source` identifies the observation.

For a checked TLS leaf, `qureddy:scan.tls_trust_source` points to its
certificate occurrence. `qureddy:scan.tls_trust_reference` gives the DNS
name or IP address. `qureddy:scan.tls_trust_name` records `match` or
`mismatch` against the subject alternative names.
`qureddy:scan.tls_trust_chain_error` records OpenSSL's result for server
authentication against the scanner's trust store. Zero means success.
An absent result leaves that check undetermined. These checks are separate
from QuScore and do not establish revocation status.

`qureddy:scan.tls_groups` lists each negotiated post-quantum or hybrid
group once with its first successful `evidence_id`, `protection`, recognized
`kem` and `nist_level`. For example, the category 3 rating of
[ML-KEM-768](https://csrc.nist.gov/pubs/fips/203/final) applies to the KEM
in [X25519MLKEM768](https://www.rfc-editor.org/rfc/rfc10024.html#section-3).
The optional `qureddy:scan.quscore_highlights` lists comma-separated
factor categories highlighted in the executive report.

`qureddy:scan.quscore_issuer` identifies the signing algorithm on the
leaf certificate. `qureddy:scan.quscore_raw` is the base plus signed
contributions before any score limit.

### DNS and email evidence

For DNS and email, `metadata.properties` links CBOM evidence references
to original scan IDs. For example, the value of
`qureddy:email.evidence/0000.id` is the ID of the corresponding
`evidence[]` record in the JSON scan. To read its saved DKIM observation,
parse `qureddy:email.evidence/0000.dkim` as JSON. The numbered prefix
uses `qureddy:dns.` for standalone DNS and `qureddy:email.` for email,
including DNS lookups made by the email scanner.

| Evidence property suffix | When present |
| --- | --- |
| `.id` | Every DNS or email observation |
| `.asset_id` | Reports containing more than one asset, so a reader can identify the delivery or domain |
| `.dns` | Redacted DNS observation, including the owner, response status and any published TLSA digests |
| `.mta_sts` | MTA-STS retrieval observation |
| `.dkim` and `.source` | DKIM signature data and the source of the verification result |
| `.context` | Delivery context, including recorded transport when supplied. Contact details are excluded. |
| `.delivery_score` | A delivery with its own entry in `summary.delivery_scores` |

Use the original IDs in `.id` to resolve the factor sources in
`qureddy:dns.policy_factors` for standalone DNS and
`qureddy:email.policy_score` for a separate email policy assessment.
Both are JSON objects. The former contains the factor list. The latter
contains the policy assessment alongside the primary grade. A batch can
share a signing algorithm and retain [distinct delivery grades](../concepts/cbom-design.md#4-decision-native-structures-settled).

In a standalone DNS report, parse `qureddy:dns.report` as JSON for the
control labels (`credit` and `missing`), counts (`breakdown`) and guidance
(`detail`, `action` and `progress`). Use `qureddy:dns.policy_factors` for
units and source IDs. A [DNSSEC finding](../masterclasses/dns-security.md#trace-a-weak-signature-to-a-cwe)
can cite a CWE in `annotations[].text` even when no control earned a score.

| Source | What can appear in the inventory |
| --- | --- |
| DNS or email policy only | TXT policy findings can refer to `endpoint`. Look for the RRset digest in collector metadata. |
| Published TLSA association | A digest component linked to its SHA-256 or SHA-512 algorithm and the records that published it. Use the DNSSEC verdict to check trust. A certificate match requires separate evidence. |
| DNSKEY and CDNSKEY | Public key material identified by its SHA-256 fingerprint. The domain-bound DS digest appears in the DNS observation. |
| DS and CDS | A digest component linked to its publishing records. Standalone DNS reports can carry [the parent comparison](../concepts/dnssec.md#how-dnssec-authenticates-mail-routes) in `qureddy:dns.delegation`. |
| Attached RRSIG | Signature material identified by fingerprint. Follow `qureddy:dns.evidence` to the signer, covered type, validity window and resolver verdict. |
| Saved SMTP session | An observed TLS version and cipher together can produce TLS components. With no recorded group, look for the negotiation occurrence on the protocol. A STARTTLS advertisement alone leaves only context. |
| [Verified live SMTP connection](cli/smtp.md#smtp-server-targets) | When available, `qureddy:email.smtp.negotiated_group` names the measured group. A corroborating leaf can supply `qureddy:email.smtp.issuer_algorithm` and `qureddy:email.smtp.issuer_level`. Check certificate coverage separately. |
| Empty Postmaster page | The document can have neither `components` nor `annotations`. Check the root and coverage before interpreting the result. |

## 4. Endpoint root

`metadata.component` has `type = application` and `bom-ref = endpoint`.
The name depends on the [target](json-schema.md#4-target).

| Target | Root name |
| --- | --- |
| TLS, SSH, IKE or explicit SMTP endpoint | Normalized `host:port` |
| DNS or email domain | Domain name without a port |
| Message without an attributable author | `message:<run-id>` |
| Certificate file or directory | Resolved local path |
| Wallet | Wallet subject, independent of the indexer host |

The root identifies the scan subject. It supplies no remote product,
vendor or version attribution.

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

A usable compatibility helper has a separate `tool/openssl-legacy`
entry. Dependencies with a failure category are omitted from the tools.
SSH uses no OpenSSL collector.

A usable IKE adapter appears as `tool/ike-scan` with
`qureddy:collector.role=external-tool-adapter` and its reported version
when available. `qureddy:collector.path` for IKE and `qureddy:openssl.path`
for OpenSSL contain only the executable basename. Both are omitted in
deterministic mode. These tools describe the scanner host.

## 6. Cryptographic assets

Observed assets use CycloneDX component type `cryptographic-asset`.

Components can carry [occurrences and finding properties](#7-findings-evidence-and-verdicts).
An algorithm derived from a recorded suite can have no occurrence of its
own. Where present, `qureddy:observation` records the strongest observation
for that algorithm, with `negotiated` ahead of `offered` and `observed`.

### Algorithms

QuReddy reuses algorithm components by `bom-ref`. Most cipher, integrity,
key exchange and signature references follow this pattern.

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
The serializer also includes `signatureAlgorithmRef` and `subjectPublicKeyRef`
when the corresponding references are available. Read the related assets
array to avoid counting the same relationship twice.

When a curve has a registry mapping, read the CycloneDX 1.7
`algorithmProperties.ellipticCurve` identifier. The `curve` field can
also appear.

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
issuer signature only when it verifies a self-signature. For an EC leaf
signed by an RSA issuer, read the RSA key size from the issuer’s certificate.

When a registry Object Identifier is known for an algorithm, it belongs at
`component.cryptoProperties.oid`, as defined by CycloneDX 1.7. It is not placed
inside `algorithmProperties`; composite suites and constructions without one
unambiguous OID remain without an OID.

#### NIST guidance by operation

Each `breachsafe:nist.guidance` property holds a JSON string for one
algorithm and role. A signature scheme can contribute separate properties
for authentication and its digest. Read the values against the catalog
version and SHA-256 in the CBOM metadata.

| Key | Meaning |
| --- | --- |
| `as_of` | Scan completion date in UTC |
| `algorithm_id` and `record_id` | Exact identity and shared NIST record in the [crypto registry](crypto-registry.md) |
| `role` | The component's function within the scheme |
| `curve_oid` | Object identifier of the named curve, separate from the algorithm OID |
| `rules` | Applicable registry rows with timelines, conditions and source citations |
| `parameters` | Additional verified inputs such as the RSA signer's modulus size |
| `by_use` | Guidance for each possible operation. A listed operation alone provides no evidence of execution. |
| `resolution` and `missing` | Whether one rule applies and which inputs would resolve an incomplete selection |
| `status`, `from` and `until` | Applicable phase and inclusive bounds when the rule resolves |
| `conditions` and `sources` | Remaining requirements and publication IDs in `nist_publications` |
| `rbg_condition` | Generator strength required to claim a parameter set's category |

For example, on 2028-01-01 the pinned guidance for ECDSA P-256 gives
`disallowed` for signing and `legacy-use` for verification. An ECDSA
signature OID alone leaves the curve open. The reader returns
`insufficient-parameters` and asks for `curve`.

For IKEv2, QuReddy uses the selected group and the scan completion date
to evaluate `ke-initiate`. A deprecated or disallowed selection produces
`ike.kex.nist`. Other selected classical groups receive `ike.kex.classical`
for long-term confidentiality risk. Both rules map to CWE-327 under
QuReddy policy. A NIST status of `acceptable` can coexist with that
long-term risk. An offer produces `ike.kex.reported`. An additional selection
produces `ike.kex.multiple` with unknown readiness. Both leave the CWE empty.

The native IKEv2 report records the primary group in `ikev2TransformTypes.ke`.
For an additional selection, follow `relatedCryptographicAssets` to the
algorithm and read `addke1.group`, `addke1.algorithm` and `addke1.evidence_id`
under the same attempt in CBOM metadata. An IKE_SA_INIT selection precedes
authentication and completion of the additional exchange.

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

The temporary key record carries the size without the public key bytes.
[Captured certificates](#12-certificate-fields) can contain public key data.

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

For `scan tls` and explicit SMTP targets, TLS protocol components carry
`qureddy:transport_mode` as `direct` or the requested upgrade mode.
Only upgrades include `qureddy:starttls_mode`. A saved delivery has a
portless target, so its connection details come from the recorded context.

IKE produces protocol components for the responder modes observed by stock
`ike-scan` and links tool-reported transform algorithms to the endpoint graph.
Transform references stay within the observed IKE version. Only IKEv2
protocol components use `ikev2TransformTypes`.

### Certificate

For a parsed leaf from a TLS probe or a
[verified SMTP connection](cli/smtp.md#smtp-server-targets), look for this component.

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

One annotation identifies a verdict. Follow its subject to the finding
properties, then look up the evidence references across the whole document.

[![Use the annotation subject and finding key to select verdict properties on the root or an asset. Match the cited evidence references to occurrences from both places.](../diagrams/reference/cbom-finding-join.svg)](../diagrams/reference/cbom-finding-join.svg)

### Evidence as occurrences

Read `evidence.occurrences[]` on `metadata.component` and on each entry
of `components[]`. An occurrence’s `location` is the target locator.
Decode `additionalContext` using the [provenance grammar](cbom-occurrence-provenance.md).
The [CBOM writer](../../src/qureddy/output/cbom_findings.py) numbers its
input observations `evidence/0000`, `evidence/0001` and so on. Use these
numbers only inside this document. A number need not match the array
index in `scan.json`. The [JSON writer](../../src/qureddy/output/index.py)
can restore a TLS certificate chain to wire order before serialization.

One observation can have several occurrences. For example, a certificate
record can be attached to the certificate, its signature algorithm and its
public key algorithm. A TLSA record stays on the root and also identifies
each published matching method. Group occurrences by `evidence_id` within
the document to avoid counting these records more than once.

### Findings as annotations

QuReddy emits one `annotations[]` entry per finding and omits the array
when the finding count is zero.

| Field | Contract |
| --- | --- |
| `bom-ref` | `annotation/finding/<key>`, unique within the document |
| `subjects` | One reference to an emitted component or `endpoint`. A finding without a matching asset uses the root. |
| `annotator` | Inline application named `qureddy`. Only the tool in `metadata.tools` declares `tool/qureddy`. |
| `timestamp` | Scan completion time or `1970-01-01T00:00:00+00:00` under `--deterministic` |
| `text` | Title, description, finding reference and hash, rule ID, finding type, readiness, severity, runtime, evidence references and confidence. Includes linked failure categories and CWE IDs when available. |

The key starts with the canonical `finding_hash` shared with JSON. If
the same hash occurs again, later keys append `-01`, `-02` and so on.
Use the full key inside this CBOM. The annotation’s **Finding hash**
retains the unsuffixed value. The **Finding reference** is the CBOM key,
distinct from the scan’s `findings[].id`.

### Finding-scoped verdict properties

On the subject, select properties beginning with
`qureddy:finding.<key>.`. Use the suffixes below to read a verdict
without parsing annotation text.

| Suffix | Meaning |
| --- | --- |
| `rule_id`, `finding_type` | Rule and specific conclusion |
| `readiness`, `severity`, `confidence` | Assessment of this finding |
| `runtime` | Collector runtime or `unknown` |
| `evidence_id` | One entry per cited CBOM evidence reference |
| `failure_category` | One entry per distinct failure category on linked evidence, when present |
| `dkim.policy`, `dkim.verdict` | DKIM policy and verification outcome when available |
| `asset_id`, `quscore_scope`, `quscore_status`, `quscore` and related score fields | Email findings carry the original asset ID and available assessment fields for that subject. A missing grade leaves the numeric field absent. |

In the [saved delivery CBOM](../../tests/artifacts/reports/delivery.cdx.json),
the DKIM annotation names `crypto/algorithm/rsa-sha256`. Its
`evidence_id` is `evidence/0000`. The SMTP session uses `evidence/0001`
on `crypto/algorithm/x25519mlkem768`. Both contribute to the **delivery**
assessment. A different delivery can reuse the same signing method and
have a different grade.

### Run-level provenance

Read the following fields on `metadata.properties`. Per-run fields are
omitted under `--deterministic`. For assessment and domain-specific
fields, see [metadata](#3-metadata).

| `metadata.properties` key | Presence | Value |
| --- | --- | --- |
| `qureddy:scan.scanner_name` | always | Scanner name, such as `email`, `tls` or `cert` |
| `qureddy:scan.status` | always | [Execution state](#9-scan-status), including IKE `no_response` and `rejected` |
| `qureddy:provenance.distribution` | when build provenance is present | Recorded distribution |
| `qureddy:provenance.source_revision`, `qureddy:provenance.source_dirty` | when supplied | Source revision and whether the source had local changes |
| `qureddy:provenance.container_digest` | when supplied | Recorded container digest |
| `qureddy:scan.readiness` | always | run-level readiness verdict |
| `qureddy:scan.nist_quantum_security_level` | one per category, when established | Distinct [levels](../reports/quscore-methods.md#nist-categories-and-quscore) from key exchange, certificate signatures, SSH host keys and wallet signatures. `0` denotes known classical evidence |
| `qureddy:scan.nist_quantum_security_level_max` | when established | Largest reported level across those algorithms. Omitted when none is known |
| `qureddy:scan.effective_readiness` | when interpretation is present | Effective readiness from the interpretation |
| `qureddy:scan.policy_id`, `qureddy:scan.policy_version` | when interpretation or a standalone DNS score is present | Assessment policy identity |
| `qureddy:scan.pqc_support` | when interpretation is present | Observed post-quantum support |
| `qureddy:scan.axis.<name>` | when interpretation is present | Separate `key_exchange`, `downgrade_resistance`, `authentication` and `protocol_hygiene` decisions |
| `qureddy:scan.reason_codes` | when available | Comma-separated interpretation reasons |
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
| `qureddy:ike.<version>.udp.installed-<index>.*` | [Installed IPsec sessions](../scans/ike.md#21-read-an-installed-session) | Each matching ESP Child SA has a separate evidence reference, selected IKE and ESP policies and available packet counters. |
| `qureddy:ike.<mode>.<transport>.<attempt>.*` | IKE scans | Each attempt retains its report evidence ID, outcome, transport, probe state, attempt number, return code and probe identity. A notification adds its name, evidence reference and numeric code when available. Reproducible output omits duration. |
| `qureddy:ike.<mode>.<transport>.<attempt>.vendor_id.*` | IKE responses with [retained lengths](../architecture/data-model.md#proposed-decision-for-ike-vendor-id-retention) | `count` gives the retained payload count. `<index>.length_octets` gives each body length, numbered from 1 in reply order. |
| `qureddy:scan.protocol_identifiers` | when recorded | Namespaced identifiers from assets, evidence and findings, values use `namespace:value` and are joined with `\|` |
| `qureddy:scan.id` | per-run | unique scan id |
| `qureddy:scan.total_attempts` | per-run | probe attempts including transient retries and one attempt per legacy protocol sweep per runtime |
| `qureddy:scan.duration_ms` | per-run TLS | elapsed wall time in milliseconds |
| `qureddy:scan.started_at` | per-run | ISO 8601 scan start time |
| `qureddy:scan.completed_at` | per-run | ISO 8601 scan completion time |
| `qureddy:target.original_input` | always | Recorded target input. A saved domain report can use the domain and a certificate scan uses a resolved path. |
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

Read these properties on [the OpenSSL tool](#5-tool-provenance) in
`metadata.tools.components`.

| `tool/openssl` property | Presence | Value |
| --- | --- | --- |
| `qureddy:collector.role` | when the OpenSSL collector is present | always `local-probe-runtime` |
| `qureddy:openssl.supports_tls13_groups` | when the collector checked TLS groups | `true` or `false` |
| `qureddy:openssl.supports_x25519mlkem768` | when the collector checked TLS groups | `true` or `false` |
| `qureddy:openssl.path` | when the collector is present, per-run | Executable basename when available |

## 8. Relationships

The dependency entry for `endpoint` lists emitted cryptographic assets
in `provides`. A report with no such assets can omit `provides`.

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
| `qureddy:scan.status` | always | `completed`, a top-level failure category, or an IKE outcome of `no_response` or `rejected` |
| `qureddy:scan.failure_category` | on typed failure | Canonical failure category |
| `qureddy:scan.coverage` | per collector receipt | JSON object with collector, runtime, scope, state and reason, plus duration when supplied outside deterministic mode |

A completed scan can have incomplete coverage. A failed scan can still
include a parsed certificate. [IKE silence and rejection](failure-categories.md#1-category-table)
alone leave readiness unknown with no scan failure category. Check
coverage and the [exit code](cli/diagnostics.md#process-status) separately.

## 10. Stable references and volatile fields

| Identifier | Use |
| --- | --- |
| `endpoint`, `crypto/...` | Resolve relationships and subjects inside a document. The same reference can recur on another target. |
| `annotation/finding/<key>` | Locate one annotation and its verdict properties inside a document, including any duplicate suffix. |
| `finding_hash` in JSON and the annotation’s **Finding hash** | Correlate an unchanged finding across reports. The [identity fields](../../src/qureddy/core/ids.py) include the asset, rule, runtime and conclusion. Changed evidence links alone do not change the hash. |
| `evidence/NNNN` | Join occurrences and finding properties inside this CBOM. Inserting or reordering evidence can change the number. |
| `serialNumber`, `metadata.timestamp` | Identify a document emission in default mode. A new rendering of a saved result can change both. |

A certificate at `crypto/certificate/leaf` can rotate. Compare the
[certificate fingerprint](#12-certificate-fields) for certificate identity
or `qureddy:pubkey.sha256` for key reuse.

## 11. Positive observation rule

The endpoint inventory uses `negotiated`, `offered` and `observed`
evidence. A TLS 1.3 suite probe must establish acceptance to create a
protocol or suite entry. A negative, failed or skipped probe can leave
an occurrence on the root without adding an algorithm to `provides`.
A completed negative check for a legacy TLS version appears in
`qureddy:protocol.not_offered` only if no probe offered that version.

For DNS and email, check what the source actually reported. A DKIM
declaration can identify a signing method even when verification fails.
A published TLSA digest can identify a hash method without any evidence
of a negotiated connection.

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

Use `--deterministic` for repeatable rendering of an unchanged scan
result. The exporter omits the document serial number and generation
timestamp, scan ID, scan times, total attempt count, collector path
properties and per-probe or coverage durations. It retains the annotations
and pins their timestamps to `1970-01-01T00:00:00+00:00`. Probe command
hashes use the executable basename in this mode.

Evidence content still matters. New DNS observation times, changed results
or a different scanner build can change the bytes. Deterministic mode
retains the report target, including certificate paths, and captured public
certificate data. Review these fields before sharing an inventory.

## 14. Validation contract

The [runtime checks](../../src/qureddy/output/cbom_semantics.py) run on
the completed document before QuReddy writes it. They reject the following.

- A `specVersion` other than `1.7`
- Duplicate `bom-ref` values, including annotation references
- Dangling dependency edges, certificate and protocol asset references,
  related material algorithm references or cipher-suite algorithm links
- Positive NIST levels inconsistent with QuReddy’s classifier
- Annotation subjects that resolve to neither the root nor an inventory component
- Secret-like fields or material detected by the exporter

The [conformance gate](../engineering/cbom-conformance.md) checks the
generator against the CycloneDX JSON schemas and the independent
`cyclonedx-cli` validator. These checks use a fixture matrix with
positive and negative cases. The installed console canary checks
successful and failed scan bytes and rendering determinism.

## 15. Evidence limits

The CBOM covers one scan of the recorded subject. A service can support
algorithms the scanner did not observe. The inventory alone cannot
establish a remote product identity, certificate trust or revocation
status, FIPS validation or compliance. For IKE, discovery evidence
leaves peer authentication, IKE_AUTH, Child SA creation and installed
security associations unverified.

## 16. Related documentation

- [Generate and validate a CBOM](../reports/cbom.md)
- [CBOM conformance gate](../engineering/cbom-conformance.md)
- [JSON output](json-schema.md)
- [Failure categories](failure-categories.md)
