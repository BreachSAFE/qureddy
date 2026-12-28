<!-- SPDX-License-Identifier: LicenseRef-QuReddy-1.0 -->

# Posture status model

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Explanation](README.md)

QuReddy reports several related but independent security statuses. This page explains how
observations become findings, signals, posture axes, HNDL assessments, and CISO-facing
evaluation text. It also distinguishes the implemented global IKE boundary from the proposed
scoped IKE-SA assessment: an IKE-SA result is not an assessment of the complete IPsec tunnel.

## Contents

1. [The status circuit](#1-the-status-circuit)
2. [Status families](#2-status-families)
3. [Many-to-many examples](#3-many-to-many-examples)
4. [IKE scope boundary](#4-ike-scope-boundary)
5. [Output contract](#5-output-contract)
6. [Current implementation boundary](#6-current-implementation-boundary)
7. [Rich4 translation guide](#7-rich4-translation-guide)

## 1. The status circuit

One acquisition creates one canonical result. The result is then projected into independent
status dimensions. A status in one dimension does not overwrite a status in another.

```text
 Evidence ──many──► Findings ──many──► Semantic signals
      │                  │                    │
      │                  │                    ├──► Readiness rollup
      │                  │                    ├──► PQC support
      │                  │                    ├──► Key-exchange axis
      │                  │                    ├──► Downgrade axis
      │                  │                    ├──► Authentication axis
      │                  │                    ├──► Protocol-hygiene axis
      │                  │                    └──► HNDL assessment
      │                  │
      └──────────── provenance and evidence references

                         Canonical ScanResult
                                  │
                 ┌────────────────┼────────────────┐
                 ▼                ▼                ▼
               Rich             JSON/JSONL         CBOM
```

The arrows are fan-out, not separate scans. Renderers consume the same result and do not
re-probe. Format adapters may project canonical facts into format-specific structures, but
posture values come from the canonical interpretation rather than renderer-specific evaluation.

## 2. Status families

| Family | Values | Question answered |
|---|---|---|
| Finding readiness | `quantum_safe`, `transitional_hybrid`, `quantum_vulnerable`, `classically_weak`, `unknown`, `not_applicable` | What does this finding say about the observed algorithm or protocol? |
| PQC support | `pure_pq_observed`, `hybrid_observed`, `classical_only_observed`, `unknown`, `not_testable` | What key-exchange capability was observed? |
| Key-exchange axis | `pure_pq`, `hybrid`, `classical`, `unknown`, `not_testable` | What key-exchange posture was observed? |
| Downgrade resistance | `acceptable`, `action_needed`, `unknown`, `not_testable` | Is fallback or downgrade control adequate? |
| Authentication | `classical`, `pure_pq`, `not_applicable`, `not_testable` | What authentication evidence was observed? |
| Protocol hygiene | `acceptable`, `action_needed`, `unknown`, `not_testable` | Does present-day protocol hygiene need work? |
| HNDL exposure | `protected`, `protected_defeasible`, `at_risk`, `unknown` | What can be concluded about future decrypt-later exposure? |
| Hygiene status | `ok`, `action_needed`, `weak`, `unknown` | How urgent is current-day remediation? |
| Effective readiness | Same `Readiness` vocabulary | What is the scan-level readiness rollup? |

These families are intentionally not interchangeable. For example, `classical_only_observed`
is a PQC-support result, while `action_needed` is a remediation status and `at_risk` is an
HNDL assessment.

## 3. Many-to-many examples

One classical key-exchange finding can drive several independent outputs:

```text
 tls.kex.classical
        │
        ├──► finding readiness       = quantum_vulnerable
        ├──► PQC support             = classical_only_observed
        ├──► key-exchange axis       = classical
        ├──► downgrade resistance    = action_needed
        ├──► hygiene status          = action_needed
        └──► HNDL exposure           = at_risk
```

Two findings can combine into a different set of outputs:

```text
 tls.kex.hybrid  +  tls.legacy.protocol_offered
        │
        ├──► PQC support             = hybrid_observed
        ├──► key-exchange axis       = hybrid
        ├──► protocol hygiene        = action_needed
        └──► HNDL exposure           = protected
```

The same evidence may therefore contribute to more than one axis, while a single axis may
depend on several findings and evidence records.

## 4. IKE scope boundary

An IKE scan observes IKE negotiation. It does not, by itself, prove the complete IPsec
security association, authentication, Phase 2, ESP/AH, or traffic-protection posture.

The global boundary is implemented: IKE key-establishment evidence leaves the endpoint-level
HNDL value `unknown`. The scoped IKE-SA assessment shown below is the proposed contract tracked
by [issue #625](https://github.com/BreachSAFE/qureddy/issues/625), not a production model.

```text
 IKE proposal and response evidence
                 │
                 ▼
        Scoped IKE-SA assessment
                 │
                 ├── classical KE  ──► at_risk
                 ├── hybrid KE     ──► protected_defeasible
                 └── incomplete    ──► unknown

 Complete IPsec tunnel posture
                 └──────────────────► unknown until separately evidenced
```

The global endpoint HNDL field therefore must not claim `protected` or `at_risk` from IKE-SA
evidence alone. A future scoped assessment will carry the IKE-SA conclusion with its own reason
codes and evidence references.

Proposed IKE interpretation:

| Observation | Global HNDL | Proposed scoped IKE-SA HNDL |
|---|---|---|
| Classical KE accepted | `unknown` | `at_risk` |
| Hybrid KE accepted | `unknown` | `protected_defeasible` |
| Silence or partial scan | `unknown` | `unknown` |
| No classical result | `unknown` | `unknown` |

`quantum_vulnerable` on an IKE finding is not the same field as global endpoint HNDL. It
describes the finding or readiness rollup; it does not prove the complete IPsec tunnel is
decryptable later.

## 5. Output contract

All output formats consume the same canonical result:

```text
ScanResult
  └── interpretation
       ├── effective
       ├── axes
       ├── hndl_exposure              # global scope
       ├── hygiene_status
       ├── reason_codes
       └── evidence_refs
```

When scoped IKE assessments are implemented, they must be added to the canonical interpretation
model, not calculated separately by Rich, JSON, JSONL, or CBOM renderers. Each scoped assessment
must identify its scope, status, reason codes, and evidence references.

CBOM remains an inventory and provenance projection. It may record the IKE protocol and exact
observed algorithm proposals, but it must not claim overall IPsec protection from an IKE-SA
observation.

## 6. Current implementation boundary

The current shared evaluator has these implemented contracts:

- PQC support, posture axes, HNDL exposure, and hygiene status serialize as distinct fields.
- KEX semantic signals require canonical finding types and matching readiness values.
- Classical-only conclusions require observed key-exchange or wallet-signature evidence and
  emit a reason code; a missing or failed probe is not treated as a clean negative observation.
- Local IKE probe failures (`local_ike_scan_broken`, timeout, malformed output, and related
  categories) resolve to `unknown`/`not_testable` with the failure category as provenance.
- The evaluator normalizes the resolved protocol before applying posture policy. IKE
  key-establishment evidence keeps global `hndl_exposure` at `unknown`; regression tests cover
  explicit, evidence-derived, and finding-derived protocol values.
- Rich, JSON, JSONL, and CBOM consume the canonical scan result.

The following work is planned rather than implemented:

- `ScopedHndlAssessment` is not yet a field on `ScanInterpretation`; issue #625 tracks it.
- The broader protocol examples and reference-document reconciliation remain in
  [issue #628](https://github.com/BreachSAFE/qureddy/issues/628). This page documents the status
  families and IKE boundary but does not complete that issue.

Until the scoped model is added, CISO-facing text must not present a scoped IKE-SA status as
though it were the global endpoint HNDL posture.

## 7. Rich4 translation guide

Rich4 is the operator-facing projection of the canonical `ScanResult`. It translates stable
machine values into readable labels, groups evidence by observation state, and uses color to
make severity and evidence state scannable. It does not create a second posture model.

### 7.1 The translation path

```mermaid
flowchart TD
    accTitle: How Rich4 receives the canonical assessment
    accDescr: The collector supplies evidence. Evidence and findings drive independent posture assessments. Rich4, JSON, JSONL and CBOM all read the resulting ScanResult.
    Target["Scan target"] --> Collector["Protocol collector"]
    Collector --> Evidence["Evidence"]:::focus
    Evidence --> Findings["Findings"]
    Evidence --> Signals["Semantic signals"]
    Findings --> Signals
    Signals --> Readiness["Readiness"]
    Signals --> Axes["Posture axes"]
    Signals --> HNDL["HNDL exposure"]
    Signals --> Hygiene["Hygiene"]
    Evidence --> Result["Canonical ScanResult"]:::result
    Findings --> Result
    Readiness --> Result
    Axes --> Result
    HNDL --> Result
    Hygiene --> Result
    Result --> Rich4["Rich4"]
    Result --> JSON["JSON and JSONL"]
    Result --> CBOM["CycloneDX CBOM"]
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

The same canonical value is therefore available to a terminal operator, a machine consumer,
and a CBOM viewer. Only the presentation changes.

### 7.2 Canonical status families

| Family | Values | Question answered |
|---|---|---|
| `Readiness` | `quantum_safe`, `transitional_hybrid`, `quantum_vulnerable`, `classically_weak`, `unknown`, `not_applicable` | What cryptographic posture was observed? |
| `Severity` | `critical`, `high`, `medium`, `low`, `info` | How urgently should this finding be handled? |
| `ObservationType` | `negotiated`, `offered`, `observed`, `inferred`, `not_offered`, `not_testable`, `no_response` | How was the evidence obtained? |
| `PqcSupport` | `pure_pq_observed`, `hybrid_observed`, `classical_only_observed`, `unknown`, `not_testable` | What PQ capability was observed? |
| `AxisStatus` | `pure_pq`, `hybrid`, `classical`, `acceptable`, `action_needed`, `unknown`, `not_testable`, `not_applicable` | What is the status of one posture axis? |
| `HndlExposure` | `protected`, `protected_defeasible`, `at_risk`, `unknown` | What can be concluded about future decrypt-later exposure? |
| `HygieneStatus` | `ok`, `action_needed`, `weak`, `unknown` | How strong is present-day protocol hygiene? |
| `Confidence` | `high`, `medium`, `low` | How strong is the finding's evidence chain? |
| `ProbeRole` | `hybrid_readiness`, `classical_control`, `hybrid_coverage`, `pure_pq_coverage` | Why did the probe run? |

These families are intentionally independent. `classical_only_observed` describes a PQC
capability result, `action_needed` describes remediation status, and `at_risk` describes HNDL
exposure. They cannot be substituted for one another.

### 7.3 Readiness translation

| Canonical value | Rich4 label | Operator meaning | Typical next step |
|---|---|---|---|
| `quantum_safe` | `Quantum Safe: OK` | Pure post-quantum protection was observed | Continue monitoring |
| `transitional_hybrid` | `Hybrid: OK` | Hybrid post-quantum and classical protection was observed | Continue migration and monitor fallback |
| `quantum_vulnerable` | `Quantum Vulnerable: REVIEW` | Classical key establishment or downgrade exposure was observed | Review key exchange and fallback |
| `classically_weak` | `Classically Weak: REVIEW` | Broken or severely weak classical crypto was observed | Remediate first |
| `unknown` | `Unknown: REVIEW` | Evidence was insufficient to determine posture | Resolve probe or dependency limitations |
| `not_applicable` | `Not applicable` | The readiness question does not apply to this observation | No readiness action |

`Hybrid: OK` is the current operator label for `transitional_hybrid`. It describes an observed
hybrid key-exchange posture. It is not a claim about general crypto agility, which is a separate
capability concerning algorithm migration and replacement.

### 7.4 Readiness and severity are different dimensions

Readiness answers what posture was observed. Severity answers how urgently a particular finding
should be handled. The same protocol version can therefore appear in findings with different
readiness and severity values.

```mermaid
flowchart TD
    accTitle: Readiness and severity for two TLS 1.3 probes
    accDescr: The hybrid probe records transitional_hybrid at info severity. The classical control records quantum_vulnerable at low severity. Each finding retains both values.
    TLS13["TLS 1.3"]:::focus --> HybridProbe["Hybrid readiness probe"]
    HybridProbe --> MLKEM["X25519MLKEM768 negotiated"]:::result
    MLKEM -->|Severity| HybridInfo["info"]
    MLKEM -->|Readiness| HybridReady["transitional_hybrid"]
    TLS13 --> ClassicalProbe["Classical control probe"]
    ClassicalProbe --> X25519["X25519 negotiated"]:::result
    X25519 -->|Severity| ClassicalLow["low"]
    X25519 -->|Readiness| ClassicalReady["quantum_vulnerable"]
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

| Finding | Readiness | Severity | Interpretation |
|---|---|---|---|
| TLS 1.3 negotiated `X25519MLKEM768` | `transitional_hybrid` | `info` | Positive hybrid observation |
| TLS 1.3 classical control accepted `X25519` | `quantum_vulnerable` | `low` | Classical fallback remains available |
| TLS 1.0 or TLS 1.1 offered | `quantum_vulnerable` | `medium` | Deprecated protocol exposure |
| TLS accepted `DES-CBC3-SHA` | `classically_weak` | `critical` | Known-weak cipher exposure |
| Certificate uses RSA or ECDSA | `not_applicable` | `info` | Classical authentication evidence |

Rich4 colors the complete finding row by severity. Protocol colors in the evidence table are
visual age cues only; they are not severity or readiness values.

### 7.5 Evidence-state translation

| Machine value | Rich4 section | Meaning |
|---|---|---|
| `negotiated` | Negotiated | The endpoint selected the algorithm during a probe |
| `offered` | Offered | The endpoint exposed or accepted the option in a capability sweep |
| `observed` | Observed | Direct evidence was collected, such as a certificate signature |
| `inferred` | Inferred | The result was derived from protocol facts |
| `not_offered` | Not offered | The endpoint explicitly did not offer the tested option |
| `not_testable` | Not testable | The scanner could not perform the test |
| `no_response` | No response | The endpoint did not provide a usable response |

```mermaid
flowchart TD
    accTitle: How to read the seven evidence states
    accDescr: Negotiated records a protocol selection. A capability check distinguishes an offer from an explicit rejection. Other facts can be observed or inferred. A check that could not run or got no reply remains unresolved.
    Record["Evidence record"]:::focus --> Resolved{"Check resolved?"}
    Resolved -->|Yes| Kind{"What did it establish?"}
    Resolved -->|No| Gap{"Why unresolved?"}
    Gap -->|Test unavailable| Untested["Not testable"]
    Gap -->|No usable reply| Silent["No response"]
    Kind -->|Protocol selection| Negotiated["Negotiated"]:::result
    Kind -->|Capability| Option{"Option available?"}
    Kind -->|Other fact| Source{"How established?"}
    Option -->|Yes| Offered["Offered"]
    Option -->|Explicit rejection| Rejected["Not offered"]
    Source -->|Directly| Observed["Observed"]
    Source -->|By deduction| Inferred["Inferred"]
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

Rich4 uses the following state palette:

| State | Color |
|---|---|
| Negotiated | Bright blue |
| Offered | Yellow |
| Observed | Cyan |
| Inferred | Magenta |
| Not offered | Dim |
| Not testable | Yellow |
| No response | Red |

### 7.6 Outcome panel

The Outcome panel is the compact operator summary. It answers three questions: what posture was
observed, how serious is the worst finding, and what should happen next.

| Field | Canonical source | Rich4 role |
|---|---|---|
| Readiness | `summary.readiness` | Overall readiness translation |
| Highest severity | `summary.highest_severity` and finding count | Urgency summary |
| NIST levels | `summary.nist_quantum_security_levels` | Observed PQ category summary |
| Recommendation | `interpretation.recommended_action` | Canonical next action |

Example:

```text
Outcome

  Readiness          Hybrid: OK
  Highest severity   Critical · 7 total
  NIST levels        0, 3
  Recommendation     Remove weak algorithms and re-scan the endpoint.
```

The Outcome panel is a rollup. The evidence and findings tables remain the source for the
underlying observations and decisions.

### 7.7 NIST levels

NIST quantum security level is metadata about the observed cryptographic mechanism. It is not a
severity value and it is not a readiness verdict.

| Value | Translation |
|---:|---|
| `0` | No NIST PQ category is established |
| `1`–`5` | The observed PQ mechanism maps to that NIST category |
| `—` | No classified level exists for that observation |

| Observation | NIST level |
|---|---:|
| `X25519` | `0` |
| ECDSA P-256 | `0` |
| `X25519MLKEM768` | `3` |
| TLS protocol availability | `—` |
| Unknown cipher | `—` |

### 7.8 Provenance and identifiers

```mermaid
flowchart TD
    accTitle: Tracing identifiers through a scan
    accDescr: Follow the scan and asset IDs to the evidence. The evidence records the runtime and probe role. A finding links to the rule ID and a stable hash for deduplication.
    Scan["scan_id"] --> Asset["asset_id"]
    Asset --> Evidence["evidence_id"]:::focus
    Evidence --> Runtime["runtime"]
    Evidence --> Finding["finding_id"]
    Evidence --> Probe["probe_role"]
    Finding --> Rule["rule_id"]
    Finding --> Hash["finding_hash"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

| Identifier | Purpose |
|---|---|
| `scan_id` | One scanner execution against a target |
| `asset_id` | Stable identity of the endpoint or account |
| `evidence_id` | One observed fact or probe result |
| `finding_id` | One finding instance in one scan |
| `finding_hash` | Stable finding content identity for deduplication |
| `rule_id` | Policy rule that produced the finding |

A rerun receives a new `scan_id` while retaining the same deterministic `asset_id` when the
target identity is unchanged.

### 7.9 Cross-format contract

```mermaid
flowchart TD
    accTitle: Who consumes each report format
    accDescr: Rich4 serves terminal users, JSON and native JSONL serve machine consumers, Nuclei JSONL feeds DefectDojo and the visualizer reads the CycloneDX inventory.
    Result["One immutable ScanResult"]:::focus --> Rich4["Rich4"]
    Result --> JSON["JSON and JSONL"]
    Result --> Nuclei["Nuclei JSONL"]
    Result --> CBOM["CycloneDX CBOM"]
    Rich4 --> Operator["Operator"]
    JSON --> API["Machine consumer"]
    Nuclei --> DefectDojo["DefectDojo"]
    CBOM --> Viewer["BreachSAFE CBOM<br/>Visualizer"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

The following fields retain the same meaning in every projection:

- `scan_id`
- `asset_id`
- `evidence_id`
- `finding_id`
- `finding_hash`
- `rule_id`
- `title`
- `severity`
- `readiness`
- NIST level
- runtime
- evidence references

### 7.10 Worked example

```text
Target: example.com:443

Negotiated
  TLSv1.3  X25519MLKEM768  NIST 3
  TLSv1.3  X25519           NIST 0

Findings
  LOW   TLSv1.3  Classical X25519 available on TLS 1.3 control probe
  INFO  TLSv1.3  TLS 1.3 negotiated a post-quantum hybrid group

Outcome
  Readiness          Hybrid: OK
  Highest severity   LOW
  NIST levels        0, 3
```

This represents hybrid protection plus a separately observed classical fallback path. The
protocol version is shared; the probe role, algorithm, readiness, and severity remain distinct.

### 7.11 Source map

| Concern | Source |
|---|---|
| Canonical enum values | `src/qureddy/core/vocabulary.py` |
| Finding title and severity | `src/qureddy/core/policy.py` |
| Canonical result model | `src/qureddy/core/models.py` |
| Posture evaluation | `src/qureddy/scanners/common/posture.py` |
| Rich4 translation | `src/qureddy/output/rich4/render.py` and `styles.py` |
| Developer class graph | `docs/architecture/data-model.md` |
| User scan guidance | `docs/how-to/scan-tls.md` |
