# CBOM design and CycloneDX interoperability

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Explanation](README.md)

[![Diátaxis explanation](https://img.shields.io/badge/Di%C3%A1taxis-explanation-8250df?style=flat-square)](https://diataxis.fr/explanation/)

Why `--format cbom` is shaped the way it is, and what a consumer can rely on.

## Contents

1. [Two consumers, different needs](#1-two-consumers-different-needs)
2. [The document shape](#2-the-document-shape-native-cyclonedx-throughout)
3. [What a consumer can rely on](#3-what-a-consumer-can-rely-on)
4. [Decision: native structures](#4-decision-native-structures-settled)

## 1. Two consumers, different needs

A scan produces three kinds of information: the observed cryptographic assets
(KEX groups, cipher suites, protocols, the leaf certificate and its signature
algorithm), QuReddy's interpretation (per-finding severity, the readiness
verdict), and the provenance trail (the exact probe command, return code, output
hashes, observation type, source module).

Two classes of consumer want different subsets:

- Generic CycloneDX tooling (IBM CBOMkit, Dependency-Track's crypto support, any
  CycloneDX 1.7 validator or SBOM platform) acts on the crypto asset inventory and
  its post-quantum posture.
- QuReddy-aware consumers, chiefly Qurum, want the full fidelity including the
  interpretation and provenance.

A CBOM is, in CycloneDX's own document-type model, an inventory. Findings and
"is this exploitable" statements belong to a separate VEX or vulnerability
document. The full scan report already exists in `--format json` (the
`qureddy.scan.v1` contract).

## 2. The document shape: native CycloneDX throughout

Every kind of information rides in a native CycloneDX 1.7 structure. There is no
separate flat `qureddy:` findings/evidence dump.

```mermaid
flowchart TD
    accTitle: How to trace a finding in a CycloneDX inventory
    accDescr: An annotation names its subject component. The component carries verdict properties and evidence occurrences. A provides relationship connects the endpoint to the asset.
    endpoint["Endpoint"] -->|provides| component["Cryptographic component"]:::focus
    annotation["Finding annotation"] -->|subjects| component
    component -->|properties| verdict["Verdict and evidence IDs"]:::result
    component -->|evidence| occurrences["Observation occurrences"]
    occurrences -->|additionalContext| provenance["Probe details"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

1. Native crypto layer. Every observed asset is a real `component` with native
   `cryptoProperties`. Algorithms carry `algorithmProperties` (primitive,
   parameterSetIdentifier, nistQuantumSecurityLevel, cryptoFunctions): KEX groups,
   the negotiated AEAD cipher suite, and certificate/host-key signature algorithms
   are all classified (X25519MLKEM768 as ML-KEM-768 at NIST category 3 per FIPS
   203; classical signatures such as ECDSA/RSA/EdDSA at level 0; ML-DSA at its FIPS
   204 category). Protocols carry `protocolProperties`, the certificate carries
   native `certificateProperties`, and a native `dependencies[].provides` graph
   ties the assets to the endpoint. Only algorithms QuReddy can classify with
   confidence are annotated; an unknown name keeps a minimal `algorithmProperties`
   rather than a fabricated value.

2. Evidence as occurrences. Each observation is attached to the crypto asset it
   describes as a `component.evidence.occurrences` entry. The probe provenance —
   observation type, role, expected group, return code, the full `command_sha256`,
   and duration — rides in the occurrence `additionalContext` string.

3. Findings as annotations. Each finding is a top-level CycloneDX `annotation`
   whose `subjects` link to the asset it concerns. `annotator` is the QuReddy tool
   component, `timestamp` is the real scan completion time, and `text` is the
   finding title plus its full description, including any standards citations.

4. Verdict as component properties. Each finding has a
   [distinct key](../reference/cbom.md#finding-scoped-verdict-properties)
   on its subject component. Read `qureddy:finding.<key>.readiness` alongside
   the severity, rule ID and evidence IDs under the same key.

5. Provenance layer. Scan, target, and tool provenance
   (`qureddy:scan.*`, `qureddy:target.*`, `qureddy:openssl.*`, including the
   run-level `qureddy:scan.readiness` and `qureddy:scan.status`) remain as
   `qureddy:`-namespaced `metadata.properties`. `properties` is a first-class
   CycloneDX extension point, so these remain producer-specific metadata while
   the document retains its CycloneDX structure.

Content addressing is opt-in: `--deterministic` omits the per-run identity fields
(serialNumber, metadata timestamp, scan id and timing, evidence duration, the
host-specific OpenSSL path, retry-varying attempt count) and pins every annotation
`timestamp` to the Unix epoch, so the same scan is byte- and digest-identical.

## 3. What a consumer can rely on

- The document is valid CycloneDX 1.7. Its inventory, evidence occurrences, and
  annotations use the corresponding CycloneDX structures; `qureddy:` properties
  carry QuReddy-specific verdict and provenance fields.
- CycloneDX consumers that implement the crypto extension can interpret the
  native crypto inventory and post-quantum fields. CVE identifiers are not
  required for this inventory.
- Findings, evidence, and the machine verdict are native CycloneDX: findings are
  top-level annotations, evidence is occurrences on the asset, and the verdict is
  queryable `qureddy:` properties on the subject component. A generic tool that does
  not read the `qureddy:` verdict keys still ingests the document; the same
  information is also in `--format json`.
- Version floor: `cryptoProperties` is CycloneDX 1.6+ and this document is 1.7, so
  tooling pinned to CycloneDX 1.6 or earlier will reject or not understand it.
- Prowler and TAO consume QuReddy's `--format json` (`qureddy.scan.v1`) through the
  endpoint collector, not the CBOM as CycloneDX.

## 4. Decision: native structures (settled)

The CBOM is a lean, valid CycloneDX 1.7 document that carries findings, evidence,
and the machine verdict in native CycloneDX structures — annotations, occurrences,
and component properties — over the native crypto layer, with only scan/target/tool
provenance left in `qureddy:` `metadata.properties`.

This is the planned graduation of the settled #169 decision, not a reversal. #169
resolved to prefer native CycloneDX "where clean" and kept a flat extension layer
only where native modelling was not yet clean; #147/#149 had explicitly deferred
`occurrences` and `annotations` as "the richer alternative". #287 (shipped 0.2.23)
completes that move: it replaces the earlier flat `qureddy:finding.NN.*` /
`qureddy:evidence.NN.*` `metadata.properties` blocks with occurrences, annotations,
and verdict properties. Generic tools still ignore the `qureddy:` verdict keys
without choking, and the native `algorithmProperties` (notably
`nistQuantumSecurityLevel`), protocol components, and cipher strength carry enough
for a foreign consumer to *derive* the weak-crypto / quantum-vulnerable findings
themselves. QuReddy and Qurum read the explicit findings from the annotations and
verdict properties. We deliberately do NOT re-model findings as CycloneDX
`vulnerabilities` (see below). Issue #169 closed.

### Rationale against `vulnerabilities`

The alternative considered was re-modelling findings as CycloneDX `vulnerabilities`
with `ratings` so foreign tools understand them natively. It was rejected: PQ-readiness
has no CVE identifier, so a `vulnerability` entry needs a synthetic id that a generic
scanner would surface as a non-CVE finding, polluting vulnerability dashboards. The
interoperability gain does not justify that, especially since the weak-crypto
conclusion is already derivable from the native `nistQuantumSecurityLevel`. Modelling
findings as annotations keeps them native and queryable without that pollution. If a
third party ever needs a machine-readable posture artifact, a separate CycloneDX VEX
is the correct vehicle, not overloading the inventory.
