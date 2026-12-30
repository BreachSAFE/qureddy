<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# `qureddy scan dir` and `qureddy scan image`

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../../README.md) › [Documentation](../../README.md) › [Reference](../README.md) › [CLI](../cli.md)

Both commands use CBOMkit Theia. Choose the source according to which files you want in the CycloneDX inventory.

## Contents

1. [Directory input](#directory-input)
2. [Image reference and access](#image-reference-and-access)
3. [Theia options](#theia-options)
4. [Inventory bytes and errors](#inventory-bytes-and-errors)
5. [Image output](#image-output)

## Directory input

```text
qureddy scan dir [OPTIONS] REFERENCE
```

Supply a readable directory. Theia inventories cryptographic artifacts on
disk. For certificate grading, use [`scan cert`](cert.md#offline-certificates).
Native installs require `cbomkit-theia`. The Docker image includes it.

```sh
qureddy scan dir /opt/application --output application.cdx.json
```

## Image reference and access

```text
qureddy scan image [OPTIONS] REFERENCE
```

Use an OCI reference that Theia can read. Check [daemon access](../../how-to/docker.md#5-run-an-artifact-scan)
for local images. Replace the sample registry and tag before running.

```sh
qureddy scan image registry.example.org/team/application:tag --output image.cdx.json
```

## Theia options

| Option | `dir` default | `image` default | Effect |
| --- | --- | --- | --- |
| `--timeout SECONDS` | `120` | `300` | Allow 1 to 300 seconds for Theia |
| `--output FILE` | stdout | stdout | Write CycloneDX bytes to a file |

Both commands accept `--help`. Use the full `--output` spelling.
Format selection, native bundles and QuScore apply to other commands.

## Inventory bytes and errors

The [adapter](../../../src/qureddy/scanners/artifact/adapter.py) checks that
the JSON object has `bomFormat: CycloneDX` and a string `specVersion`.
Full schema validation is separate. File output preserves Theia's bytes.
Standard output adds a final newline if needed. Diagnostics use stderr.

A Theia failure, missing executable or timeout exits `2`. An unwritable
output file exits `4`.

## Image output

The default timeout is 300 seconds. The [Theia options](#theia-options)
and [inventory output rules](#inventory-bytes-and-errors) also apply to
images. The CBOM describes files packaged in the image. To assess a running
service, select an endpoint command.

[Theia path](environment.md#provider-and-artifact-settings) · [Generate a CBOM](../../how-to/generate-a-cbom.md)
