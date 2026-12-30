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

A plan can list `TLS_AES_128_GCM_SHA256` even when the test budget runs
out before the first attempt. Use the catalog receipt to identify the
suite definition and the probe receipt to decide whether it was tested.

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

## Plan and outcome validation

The [offline TLS probe plan](../../src/qureddy/core/probe_plan.py) uses
`ProbePlan.from_catalog()` to bind a plan to that receipt. Validation
rejects a mismatched receipt, duplicate candidates and unknown protocol
entry IDs. A `ProbeReceipt` records one terminal state per candidate in
plan order. When loading an existing plan, use
`validate_against_catalog()` to check its receipt and references against
the intended snapshot.

The [offline tests](../../tests/test_probe_plan.py) use a single candidate,
`tls.aes-128-gcm`. Compare these receipts for the same plan.

| Terminal state | `attempted_count` | `partial` | What to verify |
| --- | ---: | --- | --- |
| `offered` | 1 | `false` | The selected value appears in the ordered offer. |
| `not_testable` | 1 | `true` | An attempt ran but could not determine support. |
| `not_attempted` | 0 | `true` | The entry has no attempts. The receipt sets `truncated` and gives a `budget_reason`. |

After a retry, the last attempt determines the terminal state. The
candidate still contributes only one to `attempted_count`.

## Catalog ratings and scan readiness

`RatingAxis` and `RatingVerdict` describe an algorithm or protocol entry
in the catalog. `Readiness` and `AxisStatus` describe the assessment of
observed evidence. The live endpoint scanners calculate posture from
the scan's findings and evidence independently of the offline catalog.

For example, to check whether a TLS server accepted `DES-CBC3-SHA`, trace
the [BadSSL measurement](../reports/trace-a-finding.md#from-a-badssl-handshake-to-defectdojo).

| Question | Record to inspect |
| --- | --- |
| Did the catalog include the algorithm? | The catalog snapshot and its entry IDs |
| Did the server accept the suite? | The `tls.legacy.cipher` observation for that endpoint and protocol version |
| Why did QuReddy flag it? | The `tls.transport.weak` finding and the `tls.legacy.protocol` sweep it cites |
| How did it affect the overall assessment? | The [posture axes and policy decision](../architecture/data-model.md#3-how-a-verdict-is-built) for that run |

[Endpoint scanners](endpoint-scanners.md) · [Registry guide](../reference/crypto-registry.md)
