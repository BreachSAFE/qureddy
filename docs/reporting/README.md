<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# QuReddy reports

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/branding/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/branding/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md)

Keep `scan.json` when you need the observations behind a result.
Use the [format reference](../reference/cli.md#10-output-formats) for
file names and bundle options.

## Contents

1. [Interpret the assessment](#interpret-the-assessment)
2. [Choose an export](#choose-an-export)

## Interpret the assessment

- [QuScore](quscore.md) explains the subject of each grade and its scoring factors.
- [Posture and status](posture-status-model.md) separates readiness, finding severity and coverage.
- [Sample reports](../how-to/sample-output.md) show how to match a finding across files.

## Choose an export

| Goal | Format | Guide |
| --- | --- | --- |
| Review a scan | Rich or Markdown | [Compare the scan and inventory views](markdown.md) |
| Process results | JSON, JSONL or CSV | [Trace evidence in JSON](../reference/json-schema.md) and [compare saved exports](../../tests/artifacts/README.md#2-compare-the-reports) |
| Send findings to another tool | Nuclei JSONL, SARIF or OCSF | [DefectDojo import](../../README.md#51-defectdojo-integration) and [event fields](../reference/cli.md#sarif-and-ocsf-fields) |
| Inventory cryptography | CycloneDX CBOM | [Design and relationships](cbom-design.md) and [CBOM fields](../reference/cbom.md) |
| Share a document | HTML or PDF | [Save both documents](../how-to/docker.md#save-html-and-pdf-together) |

[View the report diagram](../diagrams/reporting/report-outputs.svg) ·
[Compare the fields each export keeps](../explanation/scan-evidence.md#which-fields-survive-each-export)
