# Read, compare and export QuReddy reports

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md)

A score tells you where to look. Open the [BadSSL PDF](../samples/tls/badssl.com.pdf) and find the 3DES warning. The [breakdown](quscore.md#badssl-398-f) shows why several 3DES findings cost 35 points in total.

## Contents

1. [Explain a score](#explain-a-score)
2. [Choose a format](#choose-a-format)
3. [Verify a finding across reports](#verify-a-finding-across-reports)

## Explain a score

| Decision | Evidence |
| --- | --- |
| What did the grade cover? | [QuScore and its assessment scopes](quscore.md) |
| Why did a hybrid session score 600 (C)? | [Recalculate the score from JSON](quscore-usage.md) |
| Which factors or limits apply? | [Scoring rules by assessment](quscore-methods.md) |
| Did a configuration change help? | [Compare three PostgreSQL configurations](compare-scans.md#3-compare-three-postgresql-configurations) |
| Why is a DNS score provisional? | [Inspect outstanding DNS controls](../scans/dns.md) |

## Choose a format

[![A native scan supplies terminal output, documents, CycloneDX, finding exports and structured evidence.](../images/report-outputs.svg)](../images/report-outputs.svg)

| Task | Use | Guide |
| --- | --- | --- |
| Review a result in the terminal | Rich | [Read the assessment](quscore-usage.md#1-read-the-terminal-output) |
| Share a readable summary | PDF, HTML or Markdown | [Compare documents](html-and-pdf.md) · [Markdown reports](../concepts/markdown-output-architecture.md) |
| Keep the source evidence | JSON | [Inspect a scan in CI](ci.md#4-read-fields-with-jq) |
| Inventory algorithms and certificates | CycloneDX CBOM | [Generate and validate a CBOM](cbom.md) |
| Import findings into DefectDojo | Nuclei JSONL | [Create import files](sample-output.md#3-create-files-for-import) |
| Send events to another tool | JSONL, CSV, SARIF or OCSF | [Compare the export fields](../concepts/architecture.md#which-fields-survive-each-export) |

## Verify a finding across reports

Start with the [nine files from a single delivery](../../tests/artifacts/README.md#2-compare-the-reports). Match their scan identity where available. Then [resolve the finding’s evidence IDs](trace-a-finding.md#resolve-the-evidence-links) in native JSON to see which signature or connection triggered the finding.

[All report options](../reference/cli/output.md) · [How QuReddy writes a bundle](../architecture/report-publication.md)
