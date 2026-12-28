# QuReddy Documentation

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="images/branding/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="images/branding/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../README.md) › [First scan](tutorials/your-first-scan.md) › [Reports](how-to/sample-output.md) › [Command reference](reference/cli.md)

[![Latest release](https://img.shields.io/github/v/release/BreachSAFE/qureddy?display_name=tag&style=flat-square)](https://github.com/BreachSAFE/qureddy/releases/latest)

Run [your first scan](tutorials/your-first-scan.md) or [open a sample report](how-to/sample-output.md).
For a local installation, follow the [Docker guide](how-to/docker.md) or
[verify and install the CLI](how-to/install.md).

## Contents

1. [Choose a scan](#1-choose-a-scan)
2. [Read and share results](#2-read-and-share-results)
3. [How QuReddy works](#3-how-qureddy-works)

## 1. Choose a scan

[Browse all nine scanners](scanners/README.md) · [Compare reports](reporting/README.md) · [Open the diagrams](diagrams/README.md)

For mail, choose the question first. A domain can publish a strong policy
even when an individual server fails its certificate check.

```mermaid
flowchart TD
    accTitle: Four ways to check mail security
    accDescr: A domain supports DNS publication and mail policy checks. A server and port let you inspect a connection. A message supplies the signed bytes.
    Q{"What do you have?"}:::focus
    Q --> D["Domain"]
    Q --> S["Server and port"]
    Q --> M["Original message"]
    D --> P["DNSSEC and TLSA<br/>scan dns"]:::result
    D --> E["Mail policy<br/>scan email"]:::result
    S --> T["One SMTP connection<br/>scan email"]:::result
    M --> A["Signature evidence<br/>scan email"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

Replace the example domain and server with your own. Run file commands
from the directory containing your evidence.

| Question | Command and guide |
| --- | --- |
| Which DNS controls are published? | [`qureddy scan dns example.org -vvv`](reference/cli.md#mail-domain-dns) |
| How does the mail domain handle policy? | [`qureddy scan email example.org`](masterclasses/email-security.md#4-check-published-policy) |
| Does this SMTP server negotiate verified TLS? | [`qureddy scan email smtp.example.org:587`](reference/cli.md#smtp-server-targets) |
| What TLS options does it offer after STARTTLS? | [`qureddy scan tls smtp.example.org:587 --starttls smtp`](scanners/tls/README.md) |
| What did the sender sign? | [`qureddy scan email ./message.eml`](masterclasses/email-security.md#2-verify-a-message-and-change-one-line) |

If DNSSEC reads `indeterminate`, check the [resolver configuration](scanners/email/profiles.md#use-a-trusted-dns-validator)
before judging the domain. Follow the [DANE walkthrough](scanners/dns/evidence.md#reading-smtp-dane-coverage)
to distinguish a published TLSA record from an authenticated one.

| Other targets | Where to start |
| --- | --- |
| Network services | [TLS](scanners/tls/README.md), [IP with SNI](scanners/tls/custom-sni.md), [SSH and SFTP](scanners/ssh/README.md), [IKE](scanners/ike/README.md) |
| Certificates | [Compare an offline certificate with the chain a service presents](scanners/certificates/README.md) |
| Public wallet addresses | [Wallet inputs and indexer options](reference/cli.md#6-qureddy-scan-wallet) |
| Software inventory | [Directory](reference/cli.md#7-qureddy-scan-dir) or [container image](reference/cli.md#8-qureddy-scan-image) |

## 2. Read and share results

- **Assess future decryption risk.** [Harvest now, decrypt later](explanation/hndl.md)
  uses one delivery to explain how hybrid transport and an RSA signature can coexist.
- **Interpret a grade.** Check [what QuScore measures](reporting/quscore.md), the
  [DNS scoring budget](scanners/dns/evidence.md#standalone-dns-scoring-budget)
  and [why a scan can be ungraded](reference/known-limitations.md).
- **Trace a finding.** Look up [registry guidance and CWE mappings](reference/json-schema.md#finding-registry),
  then follow the evidence IDs in [native JSON](reference/json-schema.md).
- **Automate a decision.** Check the [exit code](reference/exit-codes.md),
  [failure category](reference/failure-categories.md) and [coverage in CI](how-to/json-output-for-ci.md).
- **Share a report.** Choose an [output format](reference/cli.md#10-output-formats),
  [import findings into DefectDojo](how-to/sample-output.md) or
  [generate a CycloneDX CBOM](how-to/generate-a-cbom.md) and [open it in CRYPT](how-to/sample-output.md#4-save-a-cbom-in-crypt).

The [masterclasses](masterclasses/README.md) follow a BadSSL finding, a signed mail
delivery and three IKE replies from observation to report.

Browse [all how-to guides](how-to/),
[reference material](reference/) or [design explanations](explanation/).

## 3. How QuReddy works

- **Trace a scan.** Find the collector for each command in the [architecture map](architecture/README.md).
- **Understand a finding.** Follow a result through the [data model](architecture/data-model.md) or trace a [DNS policy decision](scanners/dns/evidence.md).
- **Follow the code.** The [application deep dive](architecture/application-deep-dive.md) maps command handlers to collectors, scoring and report writers.

For bug reports and suggestions, see [Contributing to QuReddy](../CONTRIBUTING.md).
Maintainers can find development and release procedures in [Engineering](engineering/README.md).
