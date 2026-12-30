<!-- SPDX-FileCopyrightText: 2026 BreachSAFE -->
<!-- SPDX-License-Identifier: LicenseRef-QuReddy-1.0 -->

# Read an HTML report in your browser

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Reports](README.md)

Use the saved delivery report to answer two questions. Which connection protected the message in transit? Which key signed it? Open the HTML locally, then use the scan ID to match it to the PDF.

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
| [![HTML delivery report with a QuScore of 725 (B)](../images/delivery-html.png)](../images/delivery-html.png) | [![PDF showing a delivery QuScore of 725 (B) and two findings](../images/delivery-pdf.png)](../images/delivery-pdf.png) |

## 2. Generate the report locally

Use Docker and a fresh directory writable by the container user (UID 1000).
Docker needs registry access to pull the image. The scan reads a saved
delivery inside the image with networking disabled.

```sh
mkdir -p reports
docker run --rm --pull=always --network none \
  -v "$PWD/reports:/reports" docker.io/breachsafe/qureddy:latest \
  scan email /tests/artifacts/email/delivery.json --offline \
  --format html --format pdf --output-dir /reports/delivery
```

Open `report.html` or `report.pdf` in `reports/delivery/`.
The same directory contains the underlying `scan.json` and
`scan.cdx.json`. Check [exit codes](../reference/cli/diagnostics.md#process-status) if
generation fails. Use a fresh output path before retrying.

Add `--theme black` for dark reports. The default is `--theme white`.
For a host and port, QuReddy names each document
`qureddy-HOST-PORT-TIME` with the UTC completion time and an `.html`
or `.pdf` extension.

Docker includes the converter. For a native checkout, install Go and run
`just report-tools` at the repository root to [build `breachsafe-pdf`](../../third_party/breachsafe-pdf/README.md#build-and-run).
PDF output also requires WeasyPrint. Email PDF checks use `pdftotext`.
For an application that launches scans, use the
[host integration reference](../reference/host-integration.md).

## 3. Check the evidence

The converter reads the [CycloneDX inventory](../../tests/artifacts/reports/delivery.cdx.json)
to produce both HTML and PDF. Both reports list the two findings in severity
order. In the [native JSON](../../tests/artifacts/reports/delivery.json),
match `findings[].evidence_ids` to `evidence[].id` to inspect each observation.

In the saved example, `summary.quscore.status` is `limited` because the
receipt lacks a peer certificate check. The **unknown** readiness label
applies to the domain. The [delivery score](../masterclasses/email-security.md#3-read-the-smtp-session)
combines 300 base points, 375 for the SMTP connection and 50 for DKIM.

For an inventory view, [open the CBOM in CRYPT](sample-output.md#4-save-a-cbom-in-crypt).
Check report contents before sharing them with another service.
