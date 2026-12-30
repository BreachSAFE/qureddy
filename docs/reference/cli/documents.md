<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# HTML and PDF reports

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../../README.md) › [Documentation](../../README.md) › [Reference](../README.md) › [CLI](../cli.md)

Use `--format html` or `--format pdf` to render a document from the scan’s CycloneDX inventory.

## Contents

1. [HTML and PDF prerequisites](#html-and-pdf-prerequisites)
2. [Document theme](#document-theme)
3. [Document filenames](#document-filenames)
4. [Evidence in documents](#evidence-in-documents)

## HTML and PDF prerequisites

The Docker image includes the report tools. Native installations require
a matching converter.
QuReddy resolves the converter relative to its Python installation.

| Installation | Setup |
| --- | --- |
| Development checkout | Run `just report-tools` from the repository root with Go installed. |
| Standalone Python wheel | Activate its environment and [build the converter](../../../third_party/breachsafe-pdf/README.md#build-and-run) from the matching release. |
| PDF output | Install WeasyPrint. Email PDF validation also uses Poppler's `pdftotext`. |

## Document theme

HTML and PDF use the same CBOM. The default is `--theme white`.
`--theme black` requires `--format html`, `--format pdf` or both.
It affects only the selected documents. With the report tools installed,
run from the repository root.

```sh
qureddy scan email tests/fixtures/email/delivery.json --offline \
  --format html --format pdf --theme black -o documents
```

## Document filenames

Endpoint documents use `qureddy-HOST-PORT-TIME` with a UTC completion
timestamp, for example `qureddy-mail.example.org-587-2026-12-29T171717Z.pdf`.
IPv6 colons become underscores. Domains, local files and wallet accounts
use `report.pdf` and `report.html`. One format accepts an exact filename
with `-o FILE`.

## Evidence in documents

Look up IDs such as `evidence/0016` from the score and signature tables in
`scan.cdx.json`. A count such as `+4` means four additional handshakes used
the same signature algorithm. The bundle preserves available public PEM
separately. A provisional subtotal has no letter grade.

[Bundle contents](output.md#standard-bundle) · [How reports are published](../../architecture/report-publication.md)
