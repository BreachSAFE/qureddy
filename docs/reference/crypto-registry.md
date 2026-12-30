<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Crypto registry reference

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Reference](README.md)

[![Diátaxis reference](https://img.shields.io/badge/Di%C3%A1taxis-reference-1f6feb?style=flat-square)](https://diataxis.fr/reference/)

Use a finding’s `rule_id` to look up guidance and its `evidence_ids` to
check what QuReddy observed. The [finding registry](../../src/qureddy/data/registry.json)
supplies text, citations and weakness mappings. Separate code selects
collectors, resolves algorithm names and calculates scores.

## Contents

1. [Trace a report field](#1-trace-a-report-field)
2. [Read a protocol identifier](#2-read-a-protocol-identifier)
3. [Interpret classification status](#3-interpret-classification-status)
4. [Check a catalog or probe plan offline](#4-check-a-catalog-or-probe-plan-offline)

## 1. Trace a report field

| Question | Report field | Source |
| --- | --- | --- |
| Which collector ran? | `scan.scanner_name`, `dependencies[]`, `coverage[]` | TLS, SSH and IKE use [collector selection](scan-contract.md#2-registry-selection). [Other commands](scan-contract.md#4-commands-outside-the-registry) choose their scanners directly. |
| Which name or code did QuReddy recognize? | `protocol_identifiers[]` | [Protocol names and aliases](../../src/qureddy/core/protocol_identifiers.py) and the [TLS cipher suite table](../../src/qureddy/core/tls_cipher_suites.py) |
| Which algorithm properties are known? | `oid`, `classical_security_level`, `nist_quantum_security_level` | [Cryptographic metadata](../../src/qureddy/core/crypto_metadata.py) |
| What triggered the finding? | `findings[].rule_id` and `evidence_ids` | Scanner rules such as [TLS readiness policy](../../src/qureddy/core/policy.py), [SSH algorithm classification](../../src/qureddy/core/ssh_algorithms.py) and [IKE findings](../../src/qureddy/scanners/ike/classify.py) |
| Where did the recommendation and CWE come from? | `references`, `remediation`, `cwe_ids` | [Rule lookup](../../src/qureddy/core/rules.py) and [finding registry mappings](json-schema.md#finding-registry) |
| What earned points? | `summary.quscore.method`, `scope` and `factors` | [Eligible assessments](../../src/qureddy/core/score_policy.py) and the [QuScore methods](../quscore-methods.md) |

A single observation can support a finding and contribute to a score.
Follow the evidence links for each separately. A rule can have a
recommendation without a CWE or a score.

[![A finding cites evidence by ID and links to guidance by rule ID. A score factor can cite an observation independently. The observation carries protocol identifiers and algorithm properties.](../diagrams/reference/registry-lookup.svg)](../diagrams/reference/registry-lookup.svg)

<details>
<summary>Tracing a finding and a score to evidence</summary>

```mermaid
flowchart TD
    accTitle: Tracing a finding and a score to evidence
    accDescr: A finding cites evidence by ID and links to guidance by rule ID. A score factor can cite an observation independently. The observation carries protocol identifiers and algorithm properties.
    Finding["Finding"]:::focus -->|rule_id| Guidance["Registry guidance"]
    Finding -->|evidence_ids| Evidence["Observation"]:::result
    Factor["Score factor"] -->|when source is an evidence ID| Evidence
    Evidence --> Names["Protocol identifiers"]
    Evidence --> Facts["Algorithm properties"]
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

## 2. Read a protocol identifier

In the [saved delivery report](../../tests/artifacts/reports/delivery.json),
follow `email.smtp.session` to the TLS record in `evidence[]`. It records
one negotiation. Several identifiers describe that same exchange.

| Recorded field | Values under the `iana` namespace |
| --- | --- |
| `protocol_version` | `TLSv1.3` |
| `cipher_suite` | `TLS_AES_256_GCM_SHA384` and its code `0x13,0x02` |
| `negotiated_group` | `x25519mlkem768` for the recorded spelling `X25519MLKEM768` |

Each [identifier](../../src/qureddy/core/registry_identifiers.py) has a
`namespace`, `value` and `case_sensitive` flag. TLS suite aliases can use
`openssl`. Unrecognized TLS suites and groups retain their spelling under
`unknown`. SSH algorithm names use `ssh` and numeric IKE group IDs use
`ike-transform`. A `starttls` identifier records the requested upgrade.
Check `observation_type` for the outcome.

A finding combines the distinct identifiers of all its supporting
observations. [Resolve each evidence ID](json-schema.md#7-evidence) before
pairing a group with a cipher suite. The array is absent when empty.

## 3. Interpret classification status

The [report builder](../../src/qureddy/core/ids.py) resolves metadata on
evidence and findings. Read `classification_status` alongside the individual
fields. A single missing object identifier (OID) can have several causes.

| Status | Meaning |
| --- | --- |
| `classified` | QuReddy resolved at least one of the OID, NIST category or classical security level. |
| `unclassified` | The record has no resolved algorithm properties. Keep any observed name. |
| `not_applicable_composite` | The combination has no single assigned OID. Individual security levels can still be present. |
| `not_observed` | The evidence was `not_offered`, `not_testable` or `no_response`, or the finding lacks a supporting observation on its own asset. |

The saved TLS record has `not_applicable_composite` and a null OID.
It still reports NIST category 3 and 128 bits of classical security.
These values describe the observed group. The [assessment](json-schema.md#10-summary)
describes the graded subject.

## 4. Check a catalog or probe plan offline

The Python APIs below validate caller-supplied data. The CLI does not
load the [proposed registry](https://github.com/BreachSAFE/qureddy/blob/e9c3ec99fcd5348861865751e9259c2d03c3a5e3/docs/architecture/examples/qureddy-crypto-registry.proposed.json)
or the [proposed TLS plan](https://github.com/BreachSAFE/qureddy/blob/e9c3ec99fcd5348861865751e9259c2d03c3a5e3/docs/architecture/examples/tls-weak-ciphers-probe-plan.proposed.json).
Those files are design examples.

- [`compile_catalog(definition)`](../../src/qureddy/core/crypto_catalog/compiler.py)
  builds an immutable snapshot from a [`CatalogDefinition`](../../src/qureddy/core/crypto_catalog/models.py).
  It rejects ambiguous identifiers, unresolved references and references
  to sources marked unverified. The receipt identifies the registry and
  version. Its SHA-256 covers the canonical definition by default.
  `published_bytes` records a digest supplied by the caller.
- [`snapshot.classify(protocol, namespace, value)`](../../src/qureddy/core/crypto_catalog/snapshot.py)
  applies the namespace’s case policy. An exact match returns the entry,
  component algorithm IDs and ratings. An unknown match keeps the original
  value and receipt without assigning ratings. See the [catalog examples](../../tests/test_crypto_catalog.py).
- [`ProbePlan.from_catalog`](../../src/qureddy/core/probe_plan.py) checks the
  catalog receipt and candidate IDs. `ProbeReceipt` requires a terminal
  entry for every candidate in plan order. A truncated plan records a
  budget reason and `not_attempted` entries. See the [receipt examples](../../tests/test_probe_plan.py).

These checks make no connections. For a CLI run, use the
[coverage receipts](json-schema.md#51-coverage-receipts) in `scan.json`.
