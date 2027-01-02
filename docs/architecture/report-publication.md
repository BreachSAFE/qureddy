<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Report publication

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Architecture](README.md)

The CLI selects a destination and hands one native result to its writers. A bundle groups their files and records the size and digest of each published artifact.

## Contents

1. [Output projections](#output-projections)
2. [Destination selection](#destination-selection)
3. [Writer inputs](#writer-inputs)
4. [Bundle publication](#bundle-publication)
5. [Failure and recovery](#failure-and-recovery)

## Output projections

The [CLI renderer](../../src/qureddy/cli/_render.py) passes one result to
each selected writer. Native JSON keeps the evidence graph. Nuclei, CSV
and OCSF export one record per finding. The CBOM builder maps observations
to components and relationships, then attaches findings as annotations.

[![Native reports and findings come from ScanResult. The document converter reads the CBOM. Public certificate occurrences produce two extra files. The manifest is published last.](../images/report-outputs.svg)](../images/report-outputs.svg)

## Destination selection

[`select_output`](../../src/qureddy/cli/_options.py) separates stream,
file and bundle destinations before rendering. [`_render`](../../src/qureddy/cli/_render.py)
dispatches the writers. A single report or a set of selected files can
exist without a manifest. The [CLI output reference](../reference/cli/output.md)
maps each flag combination to a destination.

## Writer inputs

- [`_render_projection_files`](../../src/qureddy/cli/_render.py) writes
  `scan.json`, `scan.jsonl`, `findings.csv`, `scan.md` and full-detail `scan.rich.txt`.
  [JSONL](../../src/qureddy/output/jsonl.py) emits findings, applicable TLS 1.3
  suite rows and a final summary. `--format nuclei` emits findings only.
  SARIF and OCSF are also opt-in.
- [`build_cbom_payload`](../../src/qureddy/output/cbom.py) supplies both
  `scan.cdx.json` and `cbom.md`. Requested HTML and PDF reports pass the same
  bundled CBOM bytes to [`breachsafe-pdf`](../../src/qureddy/output/document.py).
  A standalone document request builds the CBOM in memory. The
  [email checks](../../src/qureddy/output/email_document.py) compare the
  rendered header’s identity, grade and scope with the result. For PDF,
  the check reads the first page with `pdftotext`.
- [`certificate_artifacts`](../../src/qureddy/output/certificate_files.py)
  adds `certificates.pem` and `certificates.csv` only when public PEM is present.
  Both preserve repeated occurrences and TLS wire order. Join the CSV to
  `scan.json` by evidence ID because a fingerprint can repeat.

## Bundle publication

[`publish_bundle`](../../src/qureddy/cli/_bundle.py) writes `manifest.json`
last with the size and SHA-256 digest of each artifact. Before replacing
or retiring findings and certificate exports, it matches each existing file
to the previous manifest by name, size and digest. It stages the new files
and attempts rollback if a replacement fails. A valid manifest
establishes which bytes were published. To check the exported fields,
[compare projections from the same run](../masterclasses/architecture.md#5-compare-the-same-finding).

## Failure and recovery

Distinguish a writer error from an installation error. A conversion failure
can stop the bundle before installation. A replacement failure can occur
after files have started moving. In that case the publisher attempts to
restore the earlier files.

After an interrupted publication, identify the [manifest](../reference/cli/output.md#verify-a-manifest)
for the intended run and check each listed file's size and digest. A
matching digest checks the file contents. For the meaning of a field,
[trace it to the result](../reports/trace-a-finding.md#match-a-finding-across-exports).

[Report destinations](../reference/cli/output.md#choose-a-destination) · [Recovery tests](../../tests/test_cli/test_bundle_recovery.py)
