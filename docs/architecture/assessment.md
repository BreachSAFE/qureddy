<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Assessment and validation

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Architecture](README.md)

The [saved Cloudflare PQ test report](../samples/tls/pq.cloudflareresearch.com.json)
shows hybrid readiness, critical findings and a grade of **600 (C)**.
To decide which connections still need attention, trace each finding to
the probe that produced it.

## Contents

1. [Evidence and findings](#evidence-and-findings)
2. [Canonical identifiers](#canonical-identifiers)
3. [Rule guidance](#rule-guidance)
4. [Evaluation and policy](#evaluation-and-policy)
5. [Coverage and failure handling](#coverage-and-failure-handling)
6. [Reloading a result](#reloading-a-result)

## Evidence and findings

A native result preserves three kinds of information that often change independently.

- **Observations** record what a collector measured or attempted. Each
  observation identifies its source asset.
- **Findings** apply a rule to one or more observations. A finding may
  concern a different asset from the one that supplied the evidence.
- **The summary** records the assessment for its scope. Readiness, highest
  severity and QuScore have [separate evaluation rules](#evaluation-and-policy).

Two TLS 1.3 connections in that report used different key exchanges.
Match each finding’s `evidence_ids` to `evidence[].id` and read the
observation’s `probe_role` and `negotiated_group`.

[![The hybrid readiness probe negotiated X25519MLKEM768. The classical control probe negotiated X25519 alone on another connection.](../diagrams/reporting/tls-control-probes.svg)](../diagrams/reporting/tls-control-probes.svg)

The `hybrid_readiness` probe established that the server accepted
X25519MLKEM768. The `classical_control` probe established that it also
accepted X25519 alone. The latter observation supports both a low-severity
finding and a 30-point deduction in `summary.quscore.factors`. The
critical findings came from separate TLS 1.0 checks that recorded
`DES-CBC3-SHA`. The [score breakdown](../reports/quscore.md#4-what-do-the-reports-show)
shows how these exposures affected the grade.

After changing the server policy, check that the hybrid probe still
negotiates and the control records a rejection. A timeout leaves the
fallback question open.

## Canonical identifiers

[`canonicalize_inventory`](../../src/qureddy/core/ids.py) resolves crypto
metadata, assigns stable identities and rewrites temporary evidence links.
Repeated occurrences keep distinct IDs. `scan_id` identifies one execution,
while `finding_hash` identifies a conclusion across runs. The order of
assembly depends on when the scanner has enough evidence to assess it.

| Path | When identifiers become stable |
| --- | --- |
| [TLS](../../src/qureddy/scanners/tls/scanner.py) and [email](../../src/qureddy/scanners/email/report.py) | The scanners canonicalize the inventory before computing the final summary. A factor can cite its source directly. |
| [Certificate file](../../src/qureddy/scanners/cert/scanner.py) | The scanner builds a summary first. `canonicalize_scan_result` uses the old-to-new ID map to update finding links and summary references. |

## Rule guidance

[`guidance_fields`](../../src/qureddy/core/rules.py) looks up a finding's
`rule_id` in the [rule registry](../../src/qureddy/data/registry.json).
Registered rules merge distinct citations in scanner-first order. The
[merge rules](../reference/crypto-registry.md) determine when the scanner's
wording takes precedence. `Finding` derives CWE identifiers from the rule
and can fill missing CVSS information from a mapped CWE.

This lookup happens during result assembly. It serves a different purpose
from the [collector registry](application-deep-dive.md#collection-contracts-and-registry),
which determines what can run.

## Evaluation and policy

[`build_scan_summary`](../../src/qureddy/scanners/common/posture.py) assigns
readiness from the interpretation, ranks finding severity separately and
calls `scan_quscore` for the applicable assessment. Read each field in context.

| Field | How to interpret it |
| --- | --- |
| `summary.readiness` | The [default rollup](../../src/qureddy/scanners/common/rollup.py) prioritizes observed or negotiated post-quantum evidence. With offers alone, a classical weakness takes precedence. Unresolved PQ measurements can leave readiness unknown. |
| `summary.highest_severity` | The highest severity among the findings. A hybrid negotiation can coexist with a severe finding about another enabled protocol. |
| `summary.quscore` | The assessment for its stated scope. Compare the [eligibility criteria](../reference/scan-scope.md#scan-types-and-scoring-scope) before comparing grades. |

## Coverage and failure handling

| Signal | Question it answers |
| --- | --- |
| [Process status](../reference/cli/diagnostics.md#process-status) | Did the command finish successfully? |
| `scan.status` and [`coverage[]`](../../src/qureddy/core/coverage.py) | Which checks completed? For partial, failed and skipped work, inspect the reason. |
| `summary.quscore_reason` | What limits the assessment or prevents a grade? |

A timeout during an optional check can leave earlier observations usable.
The scorer decides whether those observations support the requested scope.
A report writer can therefore receive a partial result with findings.

## Reloading a result

[`ScanResult._validate_assessment`](../../src/qureddy/core/models.py)
calls [`validate_assessment`](../../src/qureddy/core/score_policy.py).
The validator checks that the scanner owns the scoring method for the
recorded scope. Scanner-specific checks then compare the stored assessment
with the observations and, where relevant, findings and collection mode.

At render time [`build_index`](../../src/qureddy/output/index.py) rejects
duplicate IDs and missing references. A reference can resolve successfully
and still describe a different subject. Check the observation's asset as
well as the finding's asset when tracing a result.

[Result tree](data-model.md#2-the-result-tree) · [Identity](scan-identity.md) · [Report publication](report-publication.md)
