<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Markdown output architecture

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Explanation](README.md)

Open **`scan.md`** to trace a finding back to the observation.
Open **`cbom.md`** to see which cryptographic components carry that
evidence. Both files come from one scan when you use `--output-dir`.

## Contents

1. [Output map](#1-output-map)
2. [Scan document](#2-scan-document)
3. [CBOM document](#3-cbom-document)
4. [Bundle](#4-bundle)

## 1. Output map

[![The scan document reads ScanResult directly. The inventory document and the CycloneDX JSON file share the same validated payload.](../diagrams/reporting/markdown-reports.svg)](../diagrams/reporting/markdown-reports.svg)

<details>
<summary>Sources of the two Markdown documents</summary>

```mermaid
flowchart TD
    accTitle: Sources of the two Markdown documents
    accDescr: The scan document reads ScanResult directly. The inventory document and the CycloneDX JSON file share the same validated payload.
    scan["ScanResult"]:::focus --> report["scan.md"]:::result
    scan --> builder["CBOM builder"]
    builder --> payload["Validated CycloneDX payload"]
    payload --> json["scan.cdx.json"]
    payload --> inventory["cbom.md"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

The [Markdown renderer](../../src/qureddy/output/markdown.py) writes field
paths and values. It keeps repeated records under separate headings, starting
at 1. Array indexes inside a record start at 0. It collapses whitespace in
ordinary strings and prints public certificate PEM in a fenced block with
line breaks preserved. Use JSON for exact string comparisons.

## 2. Scan document

`--format markdown` writes the scan document. Its eight sections follow the
typed result in this order.

| Section | What to inspect |
| --- | --- |
| Run and Target | `scan_id`, completion status, subject and connection details |
| Dependencies and Coverage | Local tools and which checks completed, failed or never ran |
| Assets and Findings | The affected asset, rule ID and `evidence_ids[0]` for the first supporting record |
| Evidence and Summary | Match a finding’s evidence ID to `id`, then check the grade and scope |

The renderer emits the coverage section even if the list is empty.
An empty Findings section alone tells you little about collection.

## 3. CBOM document

The [bundle renderer](../../src/qureddy/cli/_render.py) builds one CycloneDX
payload. It serializes that payload to `scan.cdx.json` and passes it to
`render_cbom_markdown` for `cbom.md`. There is no separate `--format`
value for the inventory Markdown.

Read **Metadata**, **Components**, **Dependencies** and **Annotations**.
Follow an annotation’s `subjects` to the corresponding `bom-ref`. Use
[occurrence provenance](../reference/cbom-occurrence-provenance.md) to
link observations across the two documents. **Additional fields** appears
only when the payload includes other top-level keys.

## 4. Bundle

Run this example in a fresh output directory. Docker checks for the latest
image and the container reads a public root certificate offline.

```sh
mkdir cert-review
docker run --rm --pull=always --network none -v "$PWD/cert-review:/out"   docker.io/breachsafe/qureddy:latest scan cert /etc/ssl/certs/ISRG_Root_X1.pem   --output-dir /out
cd cert-review
grep -n '^## ' scan.md cbom.md
grep -c '^-----BEGIN CERTIFICATE-----' scan.md cbom.md
jq -r '.artifacts[].name' manifest.json
```

In the recorded run, **one certificate** supported **two findings** about
its signature and role. The CBOM contained **three components** and
**two annotations**. Each Markdown document contained one PEM block.

The default bundle includes both Markdown files, `scan.json`, `scan.jsonl`,
`scan.csv`, `scan.rich.txt`, `scan.cdx.json` and `manifest.json`. With public
PEM, `certificate.pem` and `evidence.csv` preserve certificate occurrences.
`scan.csv` lists findings. See the [output map](architecture.md#6-report-publication)
for optional formats and how to investigate missing fields.
