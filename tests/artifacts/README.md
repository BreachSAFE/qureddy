# Offline examples

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://breachsafe.io/breachsafe_logo.png">
    <img alt="BreachSAFE QuReddy" src="https://breachsafe.io/breachsafe_logo_light_thin.png" height="56">
  </picture>
</a>

[QuReddy](https://github.com/BreachSAFE/qureddy) › [Report gallery](https://github.com/BreachSAFE/qureddy/blob/main/README.md#66-executive-reporting-and-audit-evidence)

Try QuReddy with public certificates, DNS snapshots, signed mail and recorded deliveries.
The latest image includes [certificates](https://github.com/BreachSAFE/qureddy/tree/main/tests/fixtures/certs/) and
[signed messages](https://github.com/BreachSAFE/qureddy/tree/main/tests/fixtures/email/). All keys here are public.
Use `email/delivery.json` as the input receipt. The similarly named
`reports/delivery.json` is the resulting scan.

## Contents

1. [Try the built image](#1-try-the-built-image)
2. [Compare the reports](#2-compare-the-reports)
3. [Copy the examples](#3-copy-the-examples)
4. [Save a complete run](#4-save-a-complete-run)

## 1. Try the built image

The [published image](https://hub.docker.com/r/breachsafe/qureddy)
includes the examples under `/tests/artifacts`. Docker checks for the
latest image before each run. The scanner itself runs without network access.

```sh
docker run --rm --pull=always --network none docker.io/breachsafe/qureddy:latest \
  scan email /tests/artifacts/email/delivery.eml \
  --offline --dkim-key /tests/artifacts/email/delivery-key.txt --format rich --vvv
docker run --rm --pull=always --network none docker.io/breachsafe/qureddy:latest \
  scan email /tests/artifacts/email/delivery.json --offline --format rich --vvv
```

For a disconnected lab, run `docker pull docker.io/breachsafe/qureddy:latest`
while online. After disconnecting, replace `--pull=always` with `--pull=never`
and keep `--network none` in each command.

The message earns **606 (C)** for its DKIM evidence. The delivery earns
**725 (B)** for a recorded SMTP hop and signature. These are separate
scopes with different point budgets. The
[email masterclass](https://github.com/BreachSAFE/qureddy/blob/main/docs/how-to/scan/masterclass/email-security.md)
explains how to interpret each grade.

The example DNS snapshot contains three saved responses. The DNSSEC labels
come from the file. The report shows local validation as `not_run`. Six
controls remain unresolved, so the result is `insufficient` with no grade.

```sh
docker run --rm --pull=always --network none docker.io/breachsafe/qureddy:latest \
  scan dns /tests/artifacts/dns/snapshot.json -vvv
```

To check two forwarding seals, let QuReddy use the packaged ARC public key.
Docker blocks network access. Adding `--offline` would also disable the local
profile lookup and leave the chain unchecked.

```sh
docker run --rm --pull=always --network none \
  -e QUREDDY_EMAIL_DIR=/tests/artifacts/email/profiles \
  docker.io/breachsafe/qureddy:latest scan email /tests/artifacts/email/arc.eml --format rich --vvv
```

The two ARC sets verify. The original message lacks DKIM, so the message
score remains **300 (F)**. Try the saved profiles separately.

| Profile under `email/profiles/` | What to check |
| --- | --- |
| `qureddy.test.json` | Published mail controls earn 750 (A) |
| `sender.test.json` | Microsoft 365 provider evidence earns 400 (F) |
| `exchange.test.json` | A STARTTLS offer alone leaves the transport ungraded |

```sh
docker run --rm --pull=always --network none docker.io/breachsafe/qureddy:latest \
  scan email /tests/artifacts/email/profiles/exchange.test.json --offline
```

The single ML-DSA-87 certificate earned **850 (A+)** at scan time. The
two-certificate chain retains both records with no shared grade. Use
`scan dir` for a Theia inventory of the files in the folder.

```sh
docker run --rm --pull=always --network none docker.io/breachsafe/qureddy:latest \
  scan cert /tests/artifacts/certs/ml_dsa_87.pem --format cbom
docker run --rm --pull=always --network none docker.io/breachsafe/qureddy:latest \
  scan cert /tests/artifacts/certs/two_cert_chain.pem --format json
docker run --rm --pull=always --network none docker.io/breachsafe/qureddy:latest \
  scan dir /tests/artifacts/certs > directory.cdx.json
```

## 2. Compare the reports

These nine reports come from one saved delivery scan. Start
with the PDF, then trace the two findings back to the full JSON. Download
the HTML file and open it locally to see the rendered page. To check the
latest fields and tags, [generate new reports](#4-save-a-complete-run).

```mermaid
flowchart TD
    accTitle: Compare one recorded delivery across nine files
    accDescr: The original receipt feeds the scan. Native JSON links to findings. Human reports, event exports and the inventory reflect the same run.
    Receipt["email/delivery.json"]:::focus --> Scan["One offline delivery scan"]
    Scan --> Evidence["Native JSON and JSONL"]
    Scan --> Read["HTML, PDF and CSV"]
    Scan --> Import["SARIF, OCSF and Nuclei"]
    Scan --> Inventory["CycloneDX CBOM"]
    Evidence --> Trace["Match the two findings"]:::result
    Import --> Trace
    Inventory --> Trace
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

| Example | What to inspect |
| --- | --- |
| [PDF](reports/delivery.pdf) and [HTML](reports/delivery.html) | Delivery grade, recommendation and both findings |
| [Native JSON](reports/delivery.json) | 300 base points + 375 SMTP TLS + 20 signature + 30 DKIM coverage = 725 |
| [CSV](reports/delivery.csv) | Two rows with 140 columns and contribution tags in `Description` |
| [CycloneDX 1.7 CBOM](reports/delivery.cdx.json) | Six components and two finding annotations |
| [JSONL](reports/delivery.jsonl) | Two finding records followed by a scan summary |
| [Nuclei JSONL](reports/delivery.nuclei.jsonl) | Finding IDs, severity and scoped QuScore for DefectDojo |
| [SARIF 2.1.0](reports/delivery.sarif) | Rule IDs and scan ID in the run |
| [OCSF JSONL](reports/delivery.ocsf.jsonl) | Match each `finding_info.uid` to a JSON finding ID |

HTML and PDF preview up to three findings. For larger scans use the native
JSON for all findings, supporting evidence and score factors. When a scan
also contains a DNS assessment, compare its policy grade separately.

## 3. Copy the examples

Use a fresh directory and `tar` to copy the examples from the latest image.
The last command reads the copied receipt with the [installed CLI](https://github.com/BreachSAFE/qureddy/blob/main/docs/how-to/install.md).

```sh
mkdir -p dist/examples
docker run --rm --pull=always --network none --entrypoint tar \
  docker.io/breachsafe/qureddy:latest -C /tests/artifacts -cf - . |
  tar -xf - -C dist/examples
qureddy scan email dist/examples/email/delivery.json --offline --format rich
```

## 4. Save a complete run

The [latest release](https://github.com/BreachSAFE/qureddy/releases/latest)
includes an examples archive. Extract it to inspect the saved reports in
`examples/reports/` and two scan bundles in `runs/`.

To save the runs directly with Docker, mount writable output directories.
The image runs as UID 1000. Each run
has a manifest with file sizes and SHA-256 digests, plus JSON, CBOM, CSV,
JSONL, Rich and two Markdown views. The certificate run also saves the PEM.

```sh
mkdir -p runs/email runs/certificates
docker run --rm --pull=always --network none -v "$PWD/runs/email:/out" \
  docker.io/breachsafe/qureddy:latest \
  scan email /tests/artifacts/email/delivery.json --offline \
  --format nuclei --format html --format pdf --output-dir /out
docker run --rm --pull=always --network none -v "$PWD/runs/certificates:/out" \
  docker.io/breachsafe/qureddy:latest \
  scan cert /tests/artifacts/certs/two_cert_chain.pem --output-dir /out
```

The email command saves `scan.nuclei.jsonl` for DefectDojo and renders
`report.html` and `report.pdf` from `scan.cdx.json`. Check all three files in
`runs/email/manifest.json`. Omit either format to keep
only the other document. A failed conversion leaves the prior bundle intact.
Reusing a directory retires a previous unselected report only if it
still matches the manifest. Move an edited or unrelated
report to a separate location before reusing that directory.

For selected files only, pass `-o DIR` and repeat `--format`. With the
installed CLI and the examples from [section 3](#3-copy-the-examples),
the following command writes `scan.nuclei.jsonl`, `scan.sarif` and
`scan.ocsf.jsonl` from one scan. It needs no report converter.

```sh
receipt=dist/examples/email/delivery.json
qureddy scan email "$receipt" --offline --format nuclei --format sarif --format ocsf -o runs/imports
```

Use `-o FILE` to name one export. From a checkout, run `just report-tools`
before exporting HTML or PDF. For PDF, install WeasyPrint and add Poppler's
`pdftotext` to PATH for email validation. Prebuilt examples open without
these tools.
