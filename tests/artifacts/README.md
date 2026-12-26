# Offline examples

Try QuReddy with public certificates, DNS snapshots, signed mail and recorded deliveries.
The image packages selected [certificate](https://github.com/BreachSAFE/qureddy/tree/main/tests/fixtures/certs/) and
[email](https://github.com/BreachSAFE/qureddy/tree/main/tests/fixtures/email/) fixtures. All keys here are public.
Use `email/delivery.json` as the input receipt. The similarly named
`reports/delivery.json` is the resulting scan.

## Contents

1. [Try the built image](#1-try-the-built-image)
2. [Compare the reports](#2-compare-the-reports)
3. [Copy the examples](#3-copy-the-examples)
4. [Save a complete run](#4-save-a-complete-run)

## 1. Try the built image

Build from the repository root for the complete collection under
`/tests/artifacts`. The [0.12.0 release](https://github.com/BreachSAFE/qureddy/blob/main/docs/how-to/docker.md#10-read-a-saved-email-receipt)
uses the original examples under `/examples/email` and `/certs`.

```sh
docker build --pull -t qureddy:local .
docker run --rm --network none qureddy:local scan email /tests/artifacts/email/delivery.eml \
  --offline --dkim-key /tests/artifacts/email/delivery-key.txt --format rich4 --vvv
docker run --rm --network none qureddy:local scan email /tests/artifacts/email/delivery.json --offline --format rich4 --vvv
```

The verified message earns **606 (C)**. The saved delivery earns **725 (B)**
because it also records the SMTP negotiation. The
[email masterclass](https://github.com/BreachSAFE/qureddy/blob/main/docs/how-to/scan/masterclass/email-security.md)
explains how to interpret each grade.

The example DNS snapshot contains three saved responses. The DNSSEC labels
come from the file. Check that the report shows local validation as `not_run`.

```sh
docker run --rm --network none qureddy:local scan dns /tests/artifacts/dns/snapshot.json -vvv
```

To check two forwarding seals, let QuReddy use the packaged ARC public key.
Docker blocks network access. Adding `--offline` would also disable the local
profile lookup and leave the chain unchecked.

```sh
docker run --rm --network none -e QUREDDY_EMAIL_DIR=/tests/artifacts/email/profiles \
  qureddy:local scan email /tests/artifacts/email/arc.eml --format rich4 --vvv
```

The two ARC sets verify. The original message lacks DKIM, so the message
score remains **300 (F)**. Try the saved profiles separately.

| Profile under `email/profiles/` | What to check |
| --- | --- |
| `qureddy.test.json` | Published mail controls earn 799 (A) |
| `sender.test.json` | Microsoft 365 provider evidence earns 400 (F) |
| `exchange.test.json` | A STARTTLS offer alone leaves the transport ungraded |

```sh
docker run --rm --network none qureddy:local scan email /tests/artifacts/email/profiles/exchange.test.json --offline
```

Compare three certificate workflows. Use `scan cert` for assessment and
QuScore. Use `scan dir` for a Theia inventory of the files in the folder.

```sh
docker run --rm --network none qureddy:local scan cert /tests/artifacts/certs/ml_dsa_87.pem --format cbom
docker run --rm --network none qureddy:local scan cert /tests/artifacts/certs/two_cert_chain.pem --format json
docker run --rm --network none qureddy:local scan dir /tests/artifacts/certs > directory.cdx.json
```

## 2. Compare the reports

All nine files come from one recorded delivery scan. Start with the PDF,
then trace the two findings back to the full JSON. Download the HTML file
and open it locally to see the rendered page.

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

Export the examples without building the scanner. For the installed CLI,
run these commands from the repository root with OpenSSL 3.5 on your PATH.
Otherwise supply its absolute path with `--openssl`.

```sh
docker build --target examples --output type=local,dest=dist/examples .
qureddy scan cert dist/examples/certs/self_signed.pem --openssl "$(command -v openssl)" --format json
qureddy scan email dist/examples/email/delivery.json --offline --format rich4
```

## 4. Save a complete run

From a checkout with the locked dev environment and a local image, create
`dist/qureddy-examples.tar.gz` in one step. The script copies the examples,
runs both scans without network access and validates the two bundles before
replacing the archive. Extract it to open `examples/reports/` and `runs/`.

```sh
sh scripts/package-examples.sh qureddy:local
```

To save the runs directly with Docker, mount writable output directories.
The image runs as UID 1000. Each run
has a manifest with file sizes and SHA-256 digests, plus JSON, CBOM, CSV,
JSONL, Rich and two Markdown views. The certificate run also saves the PEM.

```sh
mkdir -p runs/email runs/certificates
docker run --rm --network none -v "$PWD/runs/email:/out" qureddy:local \
  scan email /tests/artifacts/email/delivery.json --offline --format html --format pdf --output-dir /out
docker run --rm --network none -v "$PWD/runs/certificates:/out" qureddy:local \
  scan cert /tests/artifacts/certs/two_cert_chain.pem --output-dir /out
```

The local image includes the report tools. The email command renders
`report.html` and `report.pdf` from the exact bytes of `scan.cdx.json`.
Check both files in `runs/email/manifest.json`. Omit either format to keep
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

Use `-o FILE` to name one export. Outside Docker, HTML and PDF require
`breachsafe-pdf`. For PDF, install its renderer and add Poppler's
`pdftotext` to PATH for email validation. Prebuilt examples open without
these tools.
