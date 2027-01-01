<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Data model and relationships

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Architecture](README.md)

A [`ScanResult`](../../src/qureddy/core/models.py) describes a run, its subject and the evidence behind each conclusion. Use the [JSON field reference](../reference/json-schema.md) for serialized reports and the [model catalog](../reference/model-catalog.md) for Python types.

## Contents

1. [1. Report subjects and assessments](#1-report-subjects-and-assessments)
2. [2. The result tree](#2-the-result-tree)
3. [3. How a verdict is built](#3-how-a-verdict-is-built)
4. [4. From result to report](#4-from-result-to-report)

## 1. Report subjects and assessments

The `target` field identifies the subject of a report. Its
[type](../../src/qureddy/core/target_models.py) determines which connection
details apply. For example, a DNS resolver can supply evidence about a
domain without becoming the subject of the assessment.

| Target type | Input | Assessment scope |
| --- | --- | --- |
| `ScanTarget` | TLS, SSH, IKE or an explicit SMTP server | The selected endpoint. An SMTP check covers one connection. |
| `ScanTarget` | Public wallet address | A public account. `subject` holds the address and `locator` identifies the provider. |
| `CertificateTarget` | Local certificate file or directory | The certificates at the supplied path. Multiple certificates retain their observations without a combined grade. |
| `DNSDomainTarget` | Live domain or saved DNS snapshot | Published DNS records. The summary carries a `DNSScore` and sets readiness to `not_applicable`. |
| `EmailDomainTarget` | Mail domain, original message, inbox or saved receipt | The supplied policy, message, delivery or provider evidence. |

A result can carry assessments for different subjects. The primary
assessment belongs to `summary.quscore`. The [summary reference](../reference/json-schema.md#10-summary)
describes when additional scores apply. Resolve the subject before
assigning a score to a finding.

## 2. The result tree

Native scans share one `ScanResult`. Directory and container image scans
use Theia’s separate [inventory path](../../README.md#61-output-formats).

[![A ScanResult groups the run context, evidence, findings, assets and summary. Resolve each evidence reference, then follow the two independent asset IDs.](../images/scan-result.svg)](../images/scan-result.svg)

The [output index](../../src/qureddy/output/index.py) rejects duplicate
IDs within a collection and unresolved links when it builds the lookup
tables. A finding must cite at least one observation. For example, a
delivery finding can cite a DNS answer about its parent domain. Resolve
the two `asset_id` fields separately. Use the paths below to investigate
what the collector ran and which records support a conclusion.

| JSON path | What to inspect |
| --- | --- |
| [`scan.provenance`](../reference/json-schema.md#build-provenance) | Build information supplied by the environment, when available. |
| [`dependencies[]`](../../src/qureddy/core/probe_models.py) | Runtime versions and local tool failures. |
| [`coverage[]`](../../src/qureddy/core/coverage.py) | The scope and outcome of each recorded check. A failed or skipped check can produce no finding. |
| [`evidence[].probe_result.command`](../reference/json-schema.md#8-probe-result) | The executable, arguments and timeout for a recorded subprocess probe. |
| [`evidence[]`](../reference/json-schema.md#7-evidence) | Observation type, source, confidence and any certificate, DNS, email or protocol details. |
| [`findings[].evidence_ids`](../reference/json-schema.md#9-findings) | All supporting observations in order, even if a flat export displays only one. |
| [`summary.interpretation`](../../src/qureddy/core/evaluation.py) | Where present, `axes` separates the measured dimensions and `display.evaluation` explains the assessment. |

### Proposed decision for IKE Vendor ID retention

For [#563](https://github.com/BreachSAFE/qureddy/issues/563), a responding
mode record owns an optional `ike_vendor_id_lengths` array. Keep the first
32 complete bodies of 1–256 octets in wire order, counting repetitions.
The retained count is the array length. It can undercount the wire total.
An omitted field means there is no usable observation.
On replay, lengths require a successful probe for the same responding
mode, transport and attempt. Reject raw Vendor ID fields in notes or diagnostics.

The native parser reads sizes from checked payload headers. For
`ike-scan --multiline`, discard the body and its annotation before saving
diagnostics or computing their digests. Ignore fields inside nested labels.
After an invalid body, resume at the next top-level field. An unfinished
label ends at the line break. Keep no ID digest or lookup key.
The lengths share the report's lifetime and are deleted with it.
The CBOM carries the retained count and indexed lengths under the same
attempt and evidence reference. Transform rows, negotiation, coverage
and scoring have no dependency on these lengths.

Product attribution remains unknown. Enabling it requires separate
review of independently collected lab evidence, licensing, dataset
version, provenance, confidence and conflicting or absent matches.

## 3. How a verdict is built

For TLS, SSH and IKE, the [posture calculation](../../src/qureddy/scanners/common/posture.py)
uses findings, observations and failure information. It tracks five
dimensions in `PostureAxes`. These are `pqc_support`, `key_exchange`,
`downgrade_resistance`, `authentication` and `protocol_hygiene`.

[![Findings and evidence supply posture signals and facts. The five axes and the policy evaluation feed ScanInterpretation and the final summary.](../diagrams/architecture/posture-evaluation.svg)](../diagrams/architecture/posture-evaluation.svg)

In the [saved Cloudflare PQ test report](../samples/tls/pq.cloudflareresearch.com.json),
`summary.interpretation.axes` records `key_exchange: "hybrid"`,
`authentication: "classical"` and `downgrade_resistance: "action_needed"`.
The hybrid exchange and the classical certificate signature describe
different operations. A separate control connection negotiated X25519
alone. Follow `evidence_refs` to the individual records and check
`probe_role` before assigning a group to a connection.

## 4. From result to report

The [report writers](../../src/qureddy/cli/_render.py) read the same frozen
`ScanResult` for each requested format. The finding model derives
`cwe_ids` from the [rule mapping](../../src/qureddy/core/cwe.py) before
rendering.

A projection can carry fewer fields than the native result. A finding-only
stream, for example, can be empty when the result still contains observations.
[Publication](report-publication.md) explains how the writers share that
result. [Trace a finding](../reports/trace-a-finding.md) follows one across
files.

[Identity rules](scan-identity.md) · [Assessment](assessment.md) · [Generated reference](../reference/model-catalog.md)
