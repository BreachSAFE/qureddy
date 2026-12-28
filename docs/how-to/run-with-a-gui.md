<!-- SPDX-FileCopyrightText: 2026 BreachSAFE -->
<!-- SPDX-License-Identifier: LicenseRef-QuReddy-1.0 -->

# Run QuReddy with a GUI

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [How-to guides](README.md)

[![Diátaxis how-to](https://img.shields.io/badge/Di%C3%A1taxis-how--to-2ea44f?style=flat-square)](https://diataxis.fr/how-to-guides/)

Open a standalone QuReddy HTML report in a browser. The CLI runs the
scan and writes the file. You can read it locally without running a web
server or signing in.

## Contents

1. [Open a saved report](#1-open-a-saved-report)
2. [Generate the report locally](#2-generate-the-report-locally)
3. [Check the evidence](#3-check-the-evidence)

## 1. Open a saved report

Download the [sample delivery report](../../tests/artifacts/reports/delivery.html)
and open the saved HTML file in a browser. If GitHub shows the source,
use **Download raw file**.

The HTML and PDF reports show the same scan ID and **725 (B)** for one
delivery. The two findings identify the **RSA-2048 DKIM** signature and
the **TLS 1.3** connection.

| [Download HTML](../../tests/artifacts/reports/delivery.html) | [Open PDF](../../tests/artifacts/reports/delivery.pdf) |
| --- | --- |
| [![HTML delivery report with a QuScore of 725 (B)](../images/delivery-html.png)](../images/delivery-html.png) | [![PDF showing the same scan ID, delivery QuScore of 725 (B) and two findings](../images/delivery-pdf.png)](../images/delivery-pdf.png) |

## 2. Generate the report locally

Use Docker and a fresh directory writable by the container user (UID 1000).
Docker needs registry access to pull the image. The scan reads a saved
delivery inside the image with networking disabled.

```sh
mkdir -p reports
docker run --rm --pull=always --network none \
  -v "$PWD/reports:/reports" docker.io/breachsafe/qureddy:latest \
  scan email /tests/artifacts/email/delivery.json --offline \
  --format html --output-dir /reports/delivery
```

On exit `0`, open `reports/delivery/report.html` on your computer.
The same directory contains the underlying `scan.json` and
`scan.cdx.json`. Check [exit codes](../reference/exit-codes.md) if
generation fails. Use a fresh output path before retrying.

For a native installation, see the [HTML converter requirements](../reference/cli.md#10-output-formats).
For an application that launches scans, use the
[host integration reference](../reference/host-integration.md).

## 3. Check the evidence

The HTML preview shows up to three findings. Open `scan.json` for the
full list and follow `findings[].evidence_ids` to `evidence[].id`.
In the saved example, `summary.quscore.status` is `limited` because the
receipt lacks a peer certificate check. The **unknown** readiness label
applies to the domain. The [delivery score](scan/masterclass/email-security.md#3-read-the-smtp-session)
combines 300 base points, 375 for the SMTP connection and 50 for DKIM.

[![The delivery scan supplies both native JSON and a CycloneDX inventory. The HTML converter reads that inventory. Use the native JSON to review the full evidence.](../diagrams/guides/browser-report.svg)](../diagrams/guides/browser-report.svg)

<details>
<summary>Trace a browser report to the same scan</summary>

```mermaid
flowchart TD
    accTitle: Trace a browser report to the same scan
    accDescr: The delivery scan supplies both native JSON and a CycloneDX inventory. The HTML converter reads that inventory. Use the native JSON to review the full evidence.
    Scan["Saved delivery scan"]:::focus --> Inventory["scan.cdx.json"]
    Scan --> Source["scan.json"]
    Inventory --> Preview["report.html"]
    Preview --> Review["Check findings and coverage"]:::result
    Source --> Review
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

For an inventory view, [open the CBOM in CRYPT](sample-output.md#4-save-a-cbom-in-crypt).
Check report contents before sharing them with another service.
