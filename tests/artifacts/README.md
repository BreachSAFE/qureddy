# Offline examples

Use these public lab files to try QuReddy without a domain, mailbox or
private key. The examples image build takes its inputs from the existing
[certificate](../fixtures/certs/) and [email](../fixtures/email/) fixtures.
The sample reports here are outputs. Only the delivery receipt and profiles
are JSON inputs to the email scanner.

## Contents

1. [Try the built image](#1-try-the-built-image)
2. [Compare the reports](#2-compare-the-reports)
3. [Copy the examples](#3-copy-the-examples)

## 1. Try the built image

Build from the repository root. The [0.12.0 release](../../docs/how-to/docker.md#10-read-a-saved-email-receipt)
has the original examples under `/examples/email` and `/certs`. Use the local
build below for the complete collection under `/tests/artifacts`.

```sh
docker build -t qureddy:local .
docker run --rm --network none qureddy:local scan cert /tests/artifacts/certs/ml_dsa_87.pem --format cbom
docker run --rm --network none qureddy:local scan email /tests/artifacts/email/delivery.eml \
  --offline --dkim-key /tests/artifacts/email/delivery-key.txt --format rich4 --vvv
docker run --rm --network none qureddy:local scan email /tests/artifacts/email/delivery.json --offline --format rich4 --vvv
```

Compare the verified message (606) with the recorded delivery (725).
The [email masterclass](../../docs/how-to/scan/masterclass/email-security.md)
explains the difference. The saved Exchange observation in
`email/profiles/exchange.test.json` records an offer of STARTTLS. It contains
too little evidence for a transport grade.

## 2. Compare the reports

These are three independent exports of the public delivery receipt using
the released 0.12.0 image. Timestamps and scan identifiers differ.
Compare the evidence, scores and findings across runs.

| Example | What to inspect |
| --- | --- |
| [Native JSON](reports/delivery.json) | Delivery QuScore 725, scope, factors and coverage |
| [CycloneDX 1.7 CBOM](reports/delivery.cdx.json) | Six components and two annotations |
| [SARIF 2.1.0](reports/delivery.sarif) | Two results with rule IDs and severity |

```sh
docker run --rm --network none qureddy:local scan email /tests/artifacts/email/delivery.json --offline --format json > scan.json
docker run --rm --network none qureddy:local scan email /tests/artifacts/email/delivery.json --offline --format cbom > scan.cdx.json
docker run --rm --network none qureddy:local scan email /tests/artifacts/email/delivery.json --offline --format sarif > scan.sarif
```

## 3. Copy the examples

From the repository root, export the same directory for the installed CLI.
This Docker build target needs only the selected local files. Run the
certificate command in Bash or Zsh with OpenSSL 3.5 on your PATH.
Otherwise, supply the full path to that binary with `--openssl`.

```sh
docker build --target examples --output type=local,dest=dist/examples .
qureddy scan cert dist/examples/certs/self_signed.pem --openssl "$(command -v openssl)" --format json
qureddy scan email dist/examples/email/delivery.json --offline --format rich4
```
