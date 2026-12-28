# Your first post-quantum readiness scan

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/branding/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/branding/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md)

Use Docker to read ISRG Root X1, a public root certificate included in the
QuReddy image. You can check the result without an account, a server of
your own or a local OpenSSL installation. The optional JSON step uses `jq`.

## Contents

1. [Inspect the certificate](#1-inspect-the-certificate)
2. [Check the underlying fields](#2-check-the-underlying-fields)
3. [Choose a live check](#3-choose-a-live-check)

## 1. Inspect the certificate

Docker checks for the current image before starting the container.
The scan itself runs without network access.

```sh
docker run --rm --pull=always --network none docker.io/breachsafe/qureddy:latest   scan cert /etc/ssl/certs/ISRG_Root_X1.pem --format rich4
```

On the recorded run, the **Assessment** section showed three useful fields.

| Field | Observed result | How to read it |
| --- | --- | --- |
| QuScore | 690 (C) · Certificate | The grade applies to this certificate. |
| Purpose | Certificate signing | The key can sign certificates. |
| Signature forgery | `sha256WithRSAEncryption` | The issuer used a classical signature. The report flags future forgery risk. |

The file is a symlink. Seeing `ISRG_Root_X1.crt` in the resolved target
is expected. The report does not say which TLS versions a website accepts.

## 2. Check the underlying fields

Run a second scan and select the public certificate and the assessment.
Each run creates its own scan ID.

```sh
docker run --rm --pull=always --network none docker.io/breachsafe/qureddy:latest   scan cert /etc/ssl/certs/ISRG_Root_X1.pem --format json |
  jq '{grade: (.summary.quscore | {scope, score, rating}),
       certificates: [.evidence[].certificate | select(. != null) |
         {subject, public_key_algorithm, public_key_bits, signature_algorithm}]}'
```

Look for `CN=ISRG Root X1` in the subject and `4096` in `public_key_bits`.
The public key size and the issuer’s signature algorithm describe different
properties. See the [certificate score](../reporting/quscore.md#13-offline-certificates)
to trace their contributions.

## 3. Choose a live check

```mermaid
flowchart TD
    accTitle: Choose a scan for the next question
    accDescr: Certificate evidence describes a file. To learn about a service, use a TLS endpoint, an SSH server or a mail domain as the next input.
    Q{"What do you want to verify?"}:::focus
    Q -->|Website connection| TLS["scan tls"]:::result
    Q -->|Server offers before login| SSH["scan ssh"]:::result
    Q -->|Mail domain publications| DNS["scan dns"]:::result
    Q -->|One mail connection| Mail["scan email with a port"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

For an authorized endpoint, follow the [TLS](../scanners/tls/README.md) or
[SSH](../scanners/ssh/README.md) guide. For a mail service, compare
[published domain policy](../reference/cli.md#mail-domain-dns) with
[one SMTP session](../reference/cli.md#smtp-server-targets).
See the [Docker guide](../how-to/docker.md) for networking options or
[install the CLI](../how-to/install.md) to run the commands directly.
