<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# TLS probe plans and catalog receipts

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Engineering](README.md)

Use a catalog receipt to identify the definitions behind an offline probe plan. A separate probe receipt records which candidates ran.

## Contents

1. [Catalog snapshot](#catalog-snapshot)
2. [Plan and outcome validation](#plan-and-outcome-validation)
3. [Catalog ratings and scan readiness](#catalog-ratings-and-scan-readiness)

## Catalog snapshot

[`compile_catalog()`](../../src/qureddy/core/crypto_catalog/compiler.py)
checks references in a `CatalogDefinition` and builds an immutable
`CryptoCatalogSnapshot`. Its `CatalogReceipt` records the registry ID,
version, SHA-256 digest and whether that digest covers the canonical
definition or published bytes.

[![The catalog snapshot binds a receipt and valid entry IDs to the probe plan. The probe receipt records one outcome for each candidate in plan order.](../diagrams/architecture/probe-plan.svg)](../diagrams/architecture/probe-plan.svg)

<details>
<summary>Follow the catalog and receipt references</summary>

```mermaid
flowchart TD
    accTitle: How a TLS probe plan identifies its catalog
    accDescr: The compiler builds a snapshot with a catalog receipt and protocol entry IDs. The plan checks its candidates against these entries. The probe receipt tracks one outcome for each candidate.
    Definition["CatalogDefinition"]:::focus -->|Compile| Snapshot["CryptoCatalogSnapshot"]
    Snapshot --> Receipt["CatalogReceipt"]
    Snapshot --> Entries["Protocol entry IDs"]
    Receipt --> Plan["ProbePlan"]
    Entries -->|Validate candidates| Plan
    Plan --> Outcomes["ProbeReceipt"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

## Plan and outcome validation

The [offline TLS probe plan](../../src/qureddy/core/probe_plan.py) uses
`ProbePlan.from_catalog()` to bind a plan to that receipt. Validation
rejects a mismatched receipt, duplicate candidates and unknown protocol
entry IDs. A `ProbeReceipt` records one terminal state per candidate in
plan order, including `not_attempted` when no probe ran. See the
[probe plan tests](../../tests/test_probe_plan.py) for examples.

## Catalog ratings and scan readiness

`RatingAxis` and `RatingVerdict` describe an algorithm or protocol entry
in the catalog. `Readiness` and `AxisStatus` describe the assessment of
observed evidence. The live endpoint scanners calculate posture from
the scan's findings and evidence independently of the offline catalog.

For example, to check whether a TLS server accepted `DES-CBC3-SHA`, trace
the [BadSSL measurement](../how-to/trace-a-finding.md#from-a-badssl-handshake-to-defectdojo).

| Question | Record to inspect |
| --- | --- |
| Did the catalog include the algorithm? | The catalog snapshot and its entry IDs |
| Did the server accept the suite? | The `tls.legacy.cipher` observation for that endpoint and protocol version |
| Why did QuReddy flag it? | The `tls.transport.weak` finding and the `tls.legacy.protocol` sweep it cites |
| How did it affect the overall assessment? | The [posture axes and policy decision](../architecture/data-model.md#3-how-a-verdict-is-built) for that run |

[Endpoint scanners](endpoint-scanners.md) · [Registry guide](../reference/crypto-registry.md)
