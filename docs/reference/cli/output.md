<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Output formats and bundles

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../../README.md) › [Documentation](../../README.md) › [Reference](../README.md) › [CLI](../cli.md)

Choose `--format` for the representation, `-o` for a destination or `--output-dir` for a bundle with a manifest.

## Contents

1. [Format names and files](#format-names-and-files)
2. [Choose a destination](#choose-a-destination)
3. [Selected files and a bundle](#selected-files-and-a-bundle)
4. [Standard bundle](#standard-bundle)
5. [Verify a manifest](#verify-a-manifest)
6. [Rich and severity filters](#rich-and-severity-filters)
7. [Compact and deterministic output](#compact-and-deterministic-output)

## Format names and files

Choose a format for any [native scan](../cli.md#shared-scan-options).
[Directory](artifacts.md#directory-input) and [image](artifacts.md#image-reference-and-access)
scans always emit Theia's CycloneDX inventory.

| `--format` | Standard file | Use it for |
| --- | --- | --- |
| `rich4`, `rich` | `scan.rich.txt` | Human review of findings, coverage and evidence |
| `json` | `scan.json` | Full [`qureddy.scan.v2` report](../json-schema.md) |
| `jsonl` | `scan.jsonl` | Findings, explicit TLS 1.3 suite probes when present and a final summary |
| `cbom` | `scan.cdx.json` | [CycloneDX 1.7 cryptographic inventory](../cbom.md) |
| `markdown` | `scan.md` | Scan summary for a ticket or repository |
| `csv` | `findings.csv` | Finding rows for the Prisma CSPM importer |
| `nuclei` | `scan.nuclei.jsonl` | Finding events for DefectDojo |
| `sarif` | `scan.sarif` | Rules, results and fingerprints for code review |
| `ocsf` | `scan.ocsf.jsonl` | One OCSF event per finding |
| `html` | `report.html` or [endpoint name](documents.md#document-filenames) | Standalone HTML report |
| `pdf` | `report.pdf` or [endpoint name](documents.md#document-filenames) | Printable report |

## Choose a destination

| Desired result | Options | Destination |
| --- | --- | --- |
| One stream | `--format json` | stdout. HTML and PDF default to files. |
| One named file | `--format json -o result.json` | The given path |
| One standard filename | `--format json -o reports/` | Existing directory, `reports/scan.json` |
| Multiple formats | `--format json --format cbom` | Current directory |
| Selected files in one directory | `--format json --format cbom -o reports` | Creates `reports` if needed |
| Standard bundle with an extra | `--output-dir reports --format sarif` | Bundle, extra and manifest |

Use a fresh directory for each run. Combining `-o` and `--output-dir`
exits `4`. Repeating `--format` selects file mode even for duplicate
formats. QuReddy writes each distinct file once.

[![Choose the current directory, selected files under -o or a standard bundle under --output-dir.](../../diagrams/reference/report-destinations.svg)](../../diagrams/reference/report-destinations.svg)

## Selected files and a bundle

From the repository root, compare two offline runs of the same snapshot.

```sh
qureddy scan dns tests/fixtures/dns/snapshot.json --offline \
  --format json --format cbom -o selected
qureddy scan dns tests/fixtures/dns/snapshot.json --offline \
  --output-dir bundle --format sarif
```

`selected/` contains `scan.json` and `scan.cdx.json`.
`bundle/` contains the standard files below plus `scan.sarif`.
The runs have independent scan IDs. Compare evidence within one run
using files from the same directory.

## Standard bundle

`--output-dir DIR` writes the following set.

| Contents | Files |
| --- | --- |
| Full report and event stream | `scan.json`, `scan.jsonl` |
| One row per finding, 140 Prisma CSPM columns | `findings.csv` |
| Human summaries | `scan.rich.txt`, `scan.md` |
| Inventory and its Markdown view | `scan.cdx.json`, `cbom.md` |
| Public certificates, when captured | `certificates.pem` and `certificates.csv` |
| Publication record | `manifest.json` |

Request `nuclei`, `sarif`, `ocsf`, `html` or `pdf` explicitly to add them.
Review public certificates, hostnames and local paths before sharing.

Each row in `certificates.csv` corresponds to one block in `certificates.pem`.
Repeated certificates keep their original positions. Match `evidence_id` to
`evidence[].id` in `scan.json` to find the observation behind a row.

With `--format csv -o DIR/`, QuReddy refuses to overwrite an existing
`findings.csv`. Use `-o FILE` to choose a specific output file.

When refreshing an existing bundle, QuReddy checks the previous manifest
before replacing the findings and certificate exports. An unrelated or
edited export stops the refresh with exit code `4`. Keep the existing
files and choose a fresh directory for the next scan.

## Verify a manifest

QuReddy writes the [manifest](../host-integration.md) last. Each entry lists a
file name, byte count and SHA-256 digest. In the previous example, use
`jq` and `shasum` to verify the files that QuReddy listed.

```sh
(
  cd bundle || exit 1
  jq -er '.artifacts[] | "\(.sha256)  \(.name)"' manifest.json | shasum -a 256 -c -
)
```

Use this on a bundle you just created. Each matching file prints `OK`.
The check detects changes relative to this manifest. Read `scan.status`
and `coverage[]` in `scan.json` for collection outcomes.

## Rich and severity filters

DNS and email default to `rich4`. The other native commands default to
`rich`. Both use the Rich4 renderer. Standalone `rich` adds an alias
warning on stderr. Choose `--format rich4` to suppress that warning.

`--min-severity` accepts `info`, `low`, `medium`, `high` or `critical`.
It filters the standalone Rich findings table. Machine outputs and the
standard bundle retain the complete findings. Add `-v` to see TLS factor
sources. Read the selected path alongside the highest severity across
all findings.

## Compact and deterministic output

`--compact` writes single-line JSON or CBOM. JSONL already writes one
object per line. `--deterministic` omits per-run identity and timing from
the [CBOM](../cbom.md#13-reproducibility). The same result and formatting can
yield identical CBOM bytes. Native JSON retains its scan ID and timestamps.
Fresh measurements can change the digest.

[HTML and PDF](documents.md#html-and-pdf-prerequisites) · [Finding exports](finding-exports.md#nuclei-and-email-exports) · [Streams and exit codes](diagnostics.md)
