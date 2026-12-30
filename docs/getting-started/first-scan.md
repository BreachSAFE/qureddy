# Your first post-quantum readiness scan

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Getting started](README.md)

ISRG Root X1 is a public root certificate included in the QuReddy image.
Scan it once, then use the saved report to explain why a certificate
with a 4096-bit key earned **690 (C)**. The grade covers the certificate.
A website’s key exchange needs its own measurement.

You need Docker, access to Docker Hub and a writable directory in Bash
or Zsh. The optional JSON query uses [jq](https://jqlang.org/).

## Contents

1. [Inspect the certificate](#1-inspect-the-certificate)
2. [Check the underlying fields](#2-check-the-underlying-fields)
3. [Choose a live check](#3-choose-a-live-check)

## 1. Inspect the certificate

Run the block in a directory where `first-scan` does not exist. Docker
checks the image on Docker Hub, then disables networking for the scan.
Only the new directory is mounted. The container writes both reports
as your user and Docker removes the container when it exits.

```bash
mkdir first-scan &&
  docker run --rm --pull=always --network none \
    --user "$(id -u):$(id -g)" -v "$PWD/first-scan:/reports" \
    docker.io/breachsafe/qureddy:latest \
    scan cert /etc/ssl/certs/ISRG_Root_X1.pem \
    --format rich --format json -o /reports &&
  cat first-scan/scan.rich.txt
```

On success, look for **Assessment** near the top of the report. The path
ends in `ISRG_Root_X1.crt` because the image links the PEM name to that file.
If Docker cannot write the reports, check that Docker can mount your
working directory and repeat the block in a fresh directory.

| Field | Recorded value | What it tells you |
| --- | --- | --- |
| QuScore | 690 (C) · Certificate | The grade applies to this file. |
| Purpose | Certificate signing | The certificate permits its key to sign other certificates. |
| Signature forgery | `sha256WithRSAEncryption` | QuReddy flags the classical RSA signature for migration review. |

## 2. Check the underlying fields

Open `first-scan/scan.json` or run this query. Match `scan_id` to
**Scan identity** in the text report. The query follows the subject
key’s score factor to the certificate that earned those points.

```sh
jq '.scan.scan_id as $id |
    (.summary.quscore.factors[] | select(.category == "subject_key")) as $key |
    .evidence[] | select(.id == $key.source) |
    {scan_id: $id, points: $key.points,
     certificate: (.certificate | {subject, public_key_algorithm,
       public_key_bits, signature_algorithm, is_self_signed, key_usage})}' first-scan/scan.json
```

The subject key is the public key named by the certificate. The issuer’s
signature authenticates the certificate contents. Here the same root
signed its own certificate. QuReddy scores the two properties separately.

| Contribution | Evidence in this run | Points |
| --- | --- | ---: |
| Base | One assessed certificate | 300 |
| Subject key | `rsaEncryption`, 4096 bits | +110 |
| Issuer signature | Verified RSA self-signature | +80 |
| Key usage | Includes `keyCertSign` | +100 |
| Validity | Within its validity period at scan time | +100 |
| **Total** | **Certificate grade C** | **690** |

Keep the two files together for [review](../reports/quscore-methods.md#5-offline-certificates)
or delete the `first-scan` directory when you finish.

## 3. Choose a live check

This scan leaves trust paths and traffic protection unassessed. To find
the key exchange a website accepts, use a TLS scan and look for a
negotiated group. You can [try the local HTTPS lab](../../README.md#21-run-a-self-contained-tls-assessment)
with Docker or [inspect a saved handshake](../scans/tls.md#5-read-the-verdict).

[![Certificate evidence describes a file. To learn about a service, use a TLS endpoint, an SSH server or a mail domain as the next input.](../diagrams/guides/first-live-scan.svg)](../diagrams/guides/first-live-scan.svg)

For an authorized endpoint, follow the [TLS](../scans/tls.md) or
[SSH](../scans/ssh.md) guide. For a mail service, compare
[published domain policy](../reference/cli/dns.md#mail-domain-dns) with
[one SMTP session](../reference/cli/smtp.md#smtp-server-targets).
See the [Docker guide](docker.md) for networking options or
[install the CLI](install.md) to run the commands directly.
