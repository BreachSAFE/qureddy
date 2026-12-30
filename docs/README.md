# QuReddy Documentation

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="images/qureddy-header-light.png">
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

Start with the target. A service scan shows what a client can negotiate
or what the server offers. A file inventory shows what ships on disk or
inside an image. [QuScore](quscore.md) explains which results earn a grade.

[![QuReddy checks TLS, SSH, IKE, DNS, email, certificates and public wallets. TLS, SSH, confirmed IKEv1 exposure, DNS, email and individual certificates can earn a QuScore. Directory and image scans return CycloneDX inventories.](diagrams/guides/choose-a-scan.svg)](diagrams/guides/choose-a-scan.svg)

[Browse the illustrated guides](diagrams/guides.md) · [All diagrams](diagrams/README.md) · [Compare reports](reference/cli.md#10-output-formats)

| Target | Command | What to check |
| --- | --- | --- |
| [TLS and STARTTLS](how-to/scan-tls.md) | `scan tls` | Negotiated group, accepted cipher suites, certificate chain and [server name](how-to/scan-ip-with-sni.md) |
| [SSH and SFTP](how-to/scan-ssh.md) | `scan ssh` | Key exchange, host keys, ciphers and MACs offered before login |
| [IKE gateway](how-to/scan-ike.md) | `scan ike` | [Confirmed IKEv1 exposure](quscore-methods.md#7-ikev1-exposure), replies and rejected proposals |
| [Mail domain](reference/cli.md#mail-domain-dns) | `scan dns` | Published controls, DNSSEC and TLSA records |
| [Email](how-to/scan/masterclass/email-security.md) | `scan email` | Domain policy, SMTP transport, message signatures or saved delivery evidence |
| [X.509 certificates](how-to/sample-output.md#5-compare-certificate-and-tls-results) | `scan cert` | Public keys, signatures, validity and permitted use |
| [Public wallet](reference/cli.md#6-qureddy-scan-wallet) | `scan wallet` | Address type, public account details and [provider evidence](explanation/wallet-evidence.md) |
| [Directory](reference/cli.md#7-qureddy-scan-dir) | `scan dir` | Cryptographic files in a local tree |
| [Container image](reference/cli.md#8-qureddy-scan-image) | `scan image` | Cryptographic files packaged in an OCI image |

<details>
<summary>Compare five DNS, email and STARTTLS commands</summary>

A domain can publish a strong policy even when an individual server fails
its certificate check.

Replace the example domain and server with your own. Run file commands
from the directory containing your evidence.

| Question | Command and guide |
| --- | --- |
| Which DNS controls are published? | [`qureddy scan dns example.org -vvv`](reference/cli.md#mail-domain-dns) |
| How does the mail domain handle policy? | [`qureddy scan email example.org`](how-to/scan/masterclass/email-security.md#4-check-published-policy) |
| Does this SMTP server negotiate verified TLS? | [`qureddy scan email smtp.example.org:587`](reference/cli.md#smtp-server-targets) |
| What TLS options does it offer after STARTTLS? | [`qureddy scan tls smtp.example.org:587 --starttls smtp`](how-to/scan-tls.md) |
| What did the sender sign? | [`qureddy scan email ./message.eml`](how-to/scan/masterclass/email-security.md#2-verify-a-message-and-change-one-line) |

If DNSSEC reads `indeterminate`, check the [resolver configuration](reference/email-profiles.md#use-a-trusted-dns-validator)
before judging the domain. Follow the [DANE walkthrough](architecture/dns-evidence.md#reading-smtp-dane-coverage)
to distinguish a published TLSA record from an authenticated one.

</details>

## 2. Read and share results

- **Assess future decryption risk.** [Harvest now, decrypt later](explanation/hndl.md)
  uses one delivery to explain how hybrid transport and an RSA signature can coexist.
- **Interpret a grade.** [Compare the recorded scores](diagrams/README.md#quscore-examples)
  and follow each diagram to its evidence. [QuScore](quscore.md) explains the
  scale, grade limits and deductions. Check the [scoring rules](quscore-methods.md)
  for your assessment or [verify a saved result](quscore-usage.md).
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

- **Trace a scan.** Follow the [scanner and service map](architecture/README.md#scanner-and-service-map)
  from input to report. The [system architecture](architecture/architecture.md) covers
  runtime dependencies and the boundaries between QuReddy and external tools.
- **Understand a finding.** Follow a result through the [data model](architecture/data-model.md) or trace a [DNS policy decision](architecture/dns-evidence.md).
- **Follow the code.** The [application deep dive](architecture/application-deep-dive.md) maps command handlers to collectors, scoring and report writers.

For bug reports and suggestions, see [Contributing to QuReddy](../CONTRIBUTING.md).
Maintainers can find development and release procedures in [Engineering](engineering/README.md).
