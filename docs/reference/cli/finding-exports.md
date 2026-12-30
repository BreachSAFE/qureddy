<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Finding exports

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../../README.md) › [Documentation](../../README.md) › [Reference](../README.md) › [CLI](../cli.md)

Choose Nuclei for DefectDojo, CSV for Prisma CSPM, SARIF for code review or OCSF for event processing. Keep the matching JSON report to resolve evidence IDs.

## Contents

1. [Nuclei and email exports](#nuclei-and-email-exports)
2. [Empty finding exports](#empty-finding-exports)
3. [CSV examples](#csv-examples)
4. [CSV score tags](#csv-score-tags)
5. [SARIF and OCSF fields](#sarif-and-ocsf-fields)
6. [SARIF scope](#sarif-scope)
7. [OCSF classes](#ocsf-classes)
8. [OCSF correlation](#ocsf-correlation)
9. [Check an OCSF export](#check-an-ocsf-export)

## Nuclei and email exports

Import `scan.nuclei.jsonl` with **Nuclei Scan** and minimum severity **Info**
in a separate DefectDojo engagement. The native `scan.jsonl` includes
a summary outside the Nuclei event schema. A finding's `matcher-name`
holds its hash. Read algorithms, versions and groups from `extracted-results`.

Use evidence IDs within a scan and finding hashes across scans.
[Compare saved exports](../../../tests/artifacts/README.md#2-compare-the-reports)
to see how a delivery's signature and transport remain distinct.

## Empty finding exports

CSV, Nuclei and OCSF emit one row or event per finding. For a scan with
zero findings, expect a CSV header and empty Nuclei and OCSF files.
Check `summary.finding_count`, `coverage` and `evidence` in JSON.
The [DNS snapshot](../../how-to/read-dns-report.md#read-the-four-outcomes)
illustrates this case.

## CSV examples

```sh
qureddy scan email tests/fixtures/email/delivery.json --offline --format csv -o mail.csv
qureddy scan dns tests/fixtures/dns/snapshot.json --offline --format csv
```

The CSV has 140 columns for Prisma CSPM fields and QuReddy evidence,
findings and assessments. Domain rows leave the port empty. Each finding
carries the score for its own subject.

## CSV score tags

Importers can discard extra columns. `Description` keeps the reason and
a final bracketed tag list. Split tags on the spaced vertical bar
` | ` and each tag at the first `:`.

For example, a provisional policy subtotal can include `QuScore:625`,
`quscore_method:email-policy-v3`, `quscore_scope:policy` and
`quscore_status:provisional`. Ungraded rows omit the `QuScore` tag.
Measured zeros remain explicit. Check `quscore_smtp_tls_points`,
`quscore_peer_points`, `quscore_signature_points` and `quscore_dkim_points`
for applicable email contributions.

## SARIF and OCSF fields

| Meaning | SARIF | OCSF |
| --- | --- | --- |
| Cross-run identity | `results[].fingerprints.finding_hash` | `data.finding_hash` in the `finding_info.uid` enrichment |
| Affected asset | Result artifact URI | `resources[0].uid` |
| Weakness classification | `results[].taxa` | Each `vulnerabilities[].cwe.uid` when mapped |
| Risk metadata | Result `properties` | Finding enrichment |

Both retain supplied `cvss_score` and `cvss_metrics` independently.
A supplied zero stays numeric. Exporters omit missing scores.

## SARIF scope

In `runs[].properties`, `qureddy:target.locator` identifies the scan target.
When present, `qureddy:assessment` describes the primary assessment and
`qureddy:assessment.locator` names its subject. A domain scan can select
one delivery. For a batch, resolve each result against its own asset.

## OCSF classes

| Mapping | OCSF 1.6.0 class | Fields |
| --- | --- | --- |
| At least one CWE | [Vulnerability Finding 2002](https://schema.ocsf.io/1.6.0/classes/vulnerability_finding) | One `vulnerabilities[]` entry per CWE, in source order |
| Unmapped finding, including a port-specific finding | [Detection Finding 2004](https://schema.ocsf.io/1.6.0/classes/detection_finding) | `severity_id` and no `vulnerabilities` array |

Both classes use `status_id` for lifecycle. The [QuReddy exporter](../../../src/qureddy/output/ocsf.py)
writes the scanner's confidence to `data.confidence` in the enrichment
named `confidence`. Use this field to read the original verdict.

## OCSF correlation

Match `finding_info.uid` to the native finding ID. The enrichment named
`finding_info.uid` includes `scan_id`, `asset_id`, ordered `evidence_ids`,
the finding hash and any `cwe_ids`. For a delivery, `resources[1]` identifies
the parent domain. `qureddy_assessment` applies to the first resource.
Its data gives the method, scope and status. Numeric scores include bounds
of 300 to 850 and the direction `higher_is_better`. A provisional policy
subtotal omits `quscore_rating`.

## Check an OCSF export

Run one offline scan to produce both files. Match the event count to
the native finding count and inspect the linked evidence.

```sh
qureddy scan email tests/fixtures/email/delivery.json --offline \
  --format json --format ocsf -o events
jq '.summary.finding_count' events/scan.json
jq -s 'length' events/scan.ocsf.jsonl
jq -c '.enrichments[] | select(.name == "finding_info.uid") |
  .data | {finding_hash, evidence_ids}' events/scan.ocsf.jsonl
```

[Choose a destination](output.md#choose-a-destination) · [Compare a finding across files](../../how-to/trace-a-finding.md)
