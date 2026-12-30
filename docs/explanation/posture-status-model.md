<!-- SPDX-License-Identifier: LicenseRef-QuReddy-1.0 -->

# Posture status model

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Explanation](README.md)

A TLS report can show hybrid readiness and a serious weakness at the same
time. Readiness describes the cryptography observed, severity belongs to
a finding, and [HNDL exposure](hndl.md) describes future confidentiality
risk within the measured scope.

## Contents

1. [The status circuit](#1-the-status-circuit)
2. [Status families](#2-status-families)
3. [Many-to-many examples](#3-many-to-many-examples)
4. [IKE scope boundary](#4-ike-scope-boundary)
5. [Output contract](#5-output-contract)
6. [Current implementation boundary](#6-current-implementation-boundary)
7. [Rich4 translation guide](#7-rich4-translation-guide)

## 1. The status circuit

[`build_interpretation`](../../src/qureddy/scanners/common/posture.py)
uses evidence and findings to assess key exchange, authentication and hygiene.
[`scan_readiness`](../../src/qureddy/scanners/common/rollup.py) gives a
positive post-quantum finding priority when negotiated or observed evidence
supports it. When the server only advertises algorithms, a classical
weakness takes precedence over a post-quantum offer.

The summary preserves the highest severity independently. A renderer
can display both results without rerunning any probe.

## 2. Status families

| Family | Values | Question answered |
|---|---|---|
| Readiness | `quantum_safe`, `transitional_hybrid`, `quantum_vulnerable`, `classically_weak`, `unknown`, `not_applicable` | What posture does a finding or the overall assessment describe? |
| Severity | `critical`, `high`, `medium`, `low`, `info` | How urgent is the finding? |
| Confidence | `high`, `medium`, `low` | How strong is its evidence? |
| PQC support | `pure_pq_observed`, `hybrid_observed`, `classical_only_observed`, `unknown`, `not_testable` | Which cryptographic capability did the scan observe? |
| Posture axis | `pure_pq`, `hybrid`, `classical`, `acceptable`, `action_needed`, `unknown`, `not_testable`, `not_applicable` | What can the scan establish for key exchange, downgrade resistance, authentication or protocol hygiene? |
| HNDL exposure | `protected`, `protected_defeasible`, `at_risk`, `unknown` | What does the recorded exchange imply for future decryption risk? |
| Hygiene status | `ok`, `action_needed`, `weak`, `unknown` | Does a present-day weakness need attention? |
| Coverage | `complete`, `partial`, `failed`, `not_run` | How much of the planned check did the collector complete? |

The [canonical vocabulary](../../src/qureddy/core/vocabulary.py) also defines
[observation states](#75-evidence-state-translation) and TLS probe roles.
A completed check can yield an unknown verdict.

## 3. Many-to-many examples

Consider three TLS reports with conclusive key exchange observations.
Each additional observation changes only the fields it supports.

| Observations | PQC support | HNDL exposure | What to review |
| --- | --- | --- | --- |
| Classical exchange only | `classical_only_observed` | `at_risk` | Key exchange migration |
| Hybrid exchange and a separate classical control negotiation | `hybrid_observed` | `protected_defeasible` | Clients that still use the classical path |
| Hybrid exchange and a deprecated protocol finding, without a classical exchange finding | `hybrid_observed` | `protected` | Protocol hygiene still requires action |

A deprecated protocol finding alone does not supply the
[signal for a classical exchange](../../src/qureddy/scanners/common/evaluation/facts.py).
Check the evidence for each probe before extending a verdict to other clients.

## 4. IKE scope boundary

The stock IKE collector records proposals and responses. A matching
Main Mode selection describes Phase 1 policy. A rejection applies to one
proposal. Silence leaves support unknown. See the
[IKE examples](../how-to/scan-ike.md#5-interpret-the-result).

A finding can carry `quantum_vulnerable` readiness while
`summary.interpretation.hndl_exposure` stays
[`unknown` for IKE](../../src/qureddy/scanners/common/signature_posture.py).
The collector cannot establish peer authentication or the protection
of traffic inside an IPsec tunnel.

## 5. Output contract

In native JSON, the optional [`ScanInterpretation`](../../src/qureddy/core/evaluation.py)
lives under [`summary`](../../src/qureddy/core/models.py). Follow
`summary.interpretation.evidence_refs` to the corresponding `evidence[].id`.

```text
ScanResult
  └── summary
       ├── readiness
       ├── highest_severity
       ├── quscore
       └── interpretation
            ├── effective
            ├── axes
            ├── hndl_exposure
            ├── hygiene_status
            ├── reason_codes
            └── evidence_refs
```

A [DNS report](../../src/qureddy/scanners/dns/report.py) sets
`summary.readiness` to `not_applicable` and omits `summary.interpretation`.
Use `summary.quscore.gaps` to see which DNS controls lack measurements.
A gap prevents an overall grade. A measured zero still counts toward coverage.

An [email policy report](../../src/qureddy/scanners/email/posture.py)
can have a grade and `summary.interpretation.hndl_exposure` of `unknown`.
Check the SMTP session for the key exchange that the server negotiated.

## 6. Current implementation boundary

- A missing probe cannot establish classical-only support. Check the
  [failure category](../reference/failure-categories.md) and coverage
  before interpreting `unknown` or `not_testable`.
- [Certificate](../../src/qureddy/scanners/common/certificate_posture.py)
  and [wallet](../../src/qureddy/scanners/common/signature_posture.py)
  evidence can identify signing algorithms while HNDL remains `unknown`.
- With several recorded email deliveries, the strongest demonstrated
  capability can coexist with an exposed hop. A recorded classical hop
  makes HNDL `at_risk` even when another hop used a hybrid exchange.
- Directory and image scans return Theia's CBOM directly. They have no
  QuReddy posture summary.

## 7. Rich4 translation guide

Rich4 translates the [status families](#2-status-families) for terminal
readers. The [CLI reference](../reference/cli.md#10-output-formats) explains
how to save the terminal report alongside the underlying JSON.

### 7.1 The translation path

[![Observations and findings determine the interpretation. Findings also determine the highest severity. The summary carries both to Rich4.](../diagrams/reporting/tls-assessment.svg)](../diagrams/reporting/tls-assessment.svg)

<details>
<summary>How evidence contributes to a TLS assessment</summary>

```mermaid
flowchart TD
    accTitle: How evidence contributes to a TLS assessment
    accDescr: Observations and findings determine the interpretation. Findings also determine the highest severity. The summary carries both to Rich4.
    observations["Evidence"] --> findings["Findings"]
    observations --> posture["Interpretation"]:::focus
    findings --> posture
    findings --> severity["Highest severity"]
    posture --> report["Scan summary"]
    severity --> report
    report --> panel["Rich4 assessment"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

### 7.2 Canonical status families

Start with the [status table](#2-status-families). For TLS and SSH, Rich4
translates `summary.readiness` as shown below. Certificate and email scans
use the interpretation headline when present. DNS reports show the scope
of publication checks instead.

### 7.3 Readiness translation

| Canonical value | Rich4 label | Operator meaning | Typical next step |
|---|---|---|---|
| `quantum_safe` | `Quantum Safe: OK` | Pure post-quantum protection was observed | Continue monitoring |
| `transitional_hybrid` | `Hybrid: OK` | TLS negotiated a hybrid exchange or SSH advertised one | Review the observation type and classical alternatives |
| `quantum_vulnerable` | `Quantum Vulnerable: REVIEW` | Classical key establishment or downgrade exposure was observed | Review key exchange and fallback |
| `classically_weak` | `Classically Weak: REVIEW` | Broken or severely weak classical crypto was observed | Remediate first |
| `unknown` | `Unknown: REVIEW` | Evidence was insufficient to determine posture | Resolve probe or dependency limitations |
| `not_applicable` | `Not applicable` | The readiness question does not apply to this observation | No readiness action |

Check `hndl_exposure` before interpreting `Hybrid: OK`. A separate classical
control can succeed even when the hybrid probe succeeds.

### 7.4 Readiness and severity are different dimensions

Readiness answers what posture was observed. Severity answers how urgently a particular finding
should be handled. The same protocol version can therefore appear in findings with different
readiness and severity values.

[![The hybrid probe records transitional_hybrid at info severity. The classical control records quantum_vulnerable at low severity. Each finding retains both values.](../diagrams/reporting/tls-control-probes.svg)](../diagrams/reporting/tls-control-probes.svg)

<details>
<summary>Readiness and severity for two TLS 1.3 probes</summary>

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

</details>

| Finding | Readiness | Severity | Interpretation |
|---|---|---|---|
| TLS 1.3 negotiated `X25519MLKEM768` | `transitional_hybrid` | `info` | Positive hybrid observation |
| TLS 1.3 classical control accepted `X25519` | `quantum_vulnerable` | `low` | Classical fallback remains available |
| TLS 1.0 or TLS 1.1 offered | `classically_weak` | `medium` | Deprecated protocol exposure |
| TLS 1.0 accepted `DES-CBC3-SHA` | `classically_weak` | `critical` | Weak cipher on a deprecated protocol |
| Certificate issuer used RSA or ECDSA | `not_applicable` | `info` | Issuer signature observation |

The [legacy TLS rules](../../src/qureddy/scanners/tls/_legacy_findings.py)
keep protocol and cipher findings separate. A deprecated version and a
weak cipher on that version can produce both rows in the same report.

### 7.5 Evidence-state translation

| Machine value | Rich4 section | Meaning |
|---|---|---|
| `negotiated` | Negotiated | The endpoint selected the algorithm during a probe |
| `offered` | Offered | The endpoint exposed or accepted the option in a capability sweep |
| `observed` | Observed | Direct evidence was collected, such as a certificate signature |
| `inferred` | Inferred | The result was derived from protocol facts |
| `not_offered` | Not offered | The peer declined the option or a completed sweep found no acceptance |
| `not_testable` | Not testable | The scanner could not perform the test |
| `no_response` | No response | The endpoint did not provide a usable response |

[![Negotiated records a protocol selection. A capability check distinguishes an offer from an explicit rejection. Other facts can be observed or inferred. A check that could not run or got no reply remains unresolved.](../diagrams/reporting/evidence-states.svg)](../diagrams/reporting/evidence-states.svg)

<details>
<summary>How to read the seven evidence states</summary>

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
    Option -->|No| Rejected["Not offered"]
    Source -->|Directly| Observed["Observed"]
    Source -->|By deduction| Inferred["Inferred"]
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

### 7.6 Assessment panel

[`_print_assessment`](../../src/qureddy/output/rich4/assessment.py) displays
the grade and its scope alongside readiness and the highest finding severity.
It adds `summary.interpretation.recommended_action` when an interpretation
exists. For DNS, check the direct publication and coverage rows to understand
why the report might lack a grade.

### 7.7 NIST levels

The NIST level describes an observed cryptographic mechanism. Read the
finding's severity and the report's readiness separately.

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

In native JSON, match `findings[].evidence_ids` to `evidence[].id`.
Read the source, runtime and probe role on the linked observation.
`findings[].rule_id` identifies the rule that interpreted it.

Use `scan.scan_id` to group reports from one execution. Compare
`assets[].identity_hash` and `findings[].finding_hash` across runs.
The [scan identity guide](../architecture/scan-identity.md) explains
when those hashes change.

### 7.9 Cross-format contract

[![Rich4 serves terminal users, JSON and native JSONL serve machine consumers, Nuclei JSONL feeds DefectDojo and the visualizer reads the CycloneDX inventory.](../diagrams/reporting/report-consumers.svg)](../diagrams/reporting/report-consumers.svg)

<details>
<summary>Who consumes each report format</summary>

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

</details>

Projections expose different subsets of the result. For example, native JSONL
includes a final summary, while Nuclei JSONL emits findings only. Keep the
[native JSON](../reference/json-schema.md) when you need the full set of
evidence links.

### 7.10 Worked example

The [hybrid PostgreSQL report](../samples/tls/postgres-after.cdx.json)
from the [local scoring build](../quscore-methods.md#8-archived-scoring) earned **795 (A)**.
The TLS 1.3 handshake used `X25519MLKEM768` and a separate control
negotiated `X25519`. The exchange levels were 3 and 0 respectively.
The ML-DSA-87 issuer signature added category 5 to the inventory.

The report shows `Hybrid: OK` with a highest severity of `low`.
The classical fallback explains why `summary.interpretation.hndl_exposure`
is `protected_defeasible` even with an A grade.

### 7.11 Source map

| Concern | Source |
|---|---|
| Canonical enum values | [`core/vocabulary.py`](../../src/qureddy/core/vocabulary.py) |
| TLS key exchange findings | [`core/policy.py`](../../src/qureddy/core/policy.py) |
| Canonical result | [`core/models.py`](../../src/qureddy/core/models.py) |
| Posture evaluation | [`scanners/common/posture.py`](../../src/qureddy/scanners/common/posture.py) |
| Assessment panel | [`output/rich4/assessment.py`](../../src/qureddy/output/rich4/assessment.py) |
| Developer class graph | [Data model](../architecture/data-model.md) |
| TLS scan guidance | [Scan a TLS endpoint](../how-to/scan-tls.md) |
