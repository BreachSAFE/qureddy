# Scan with QuReddy and interpret the results

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../README.md) › Documentation

Start with [your first scan](tutorials/your-first-scan.md) or open the [BadSSL report](#2-read-and-share-results) to see why a server with a verified certificate chain scored 398 (F).

## Contents

1. [Choose a scan](#1-choose-a-scan)
2. [Read and share results](#2-read-and-share-results)
3. [How QuReddy works](#3-how-qureddy-works)

| Task | Start here |
| --- | --- |
| Install QuReddy | [Docker](how-to/docker.md) · [Verify and install the CLI](how-to/install.md) · [![Latest release](https://img.shields.io/github/v/release/BreachSAFE/qureddy?display_name=tag&style=flat-square)](https://github.com/BreachSAFE/qureddy/releases/latest) |
| Run a scan | [First scan](tutorials/your-first-scan.md) · [How-to guides](how-to/README.md) · [Command reference](reference/cli.md) |
| Read an assessment | [Sample reports](how-to/sample-output.md) · [QuScore](quscore.md) · [Explanations](explanation/README.md) |
| Look up fields and formats | [Reference](reference/README.md) · [Report files](reference/cli/output.md) |
| Follow the implementation | [Architecture](architecture/README.md) · [Engineering](engineering/README.md) |

## 1. Choose a scan

Start with the target. A service scan shows what a client can negotiate
or what the server offers. A file inventory shows what ships on disk or
inside an image. [QuScore](quscore.md) explains which results earn a grade.

[![QuReddy checks TLS, SSH, IKE, DNS, email, certificates and public wallets. TLS, SSH, confirmed IKEv1 exposure, DNS, email and individual certificates can earn a QuScore. Directory and image scans return CycloneDX inventories.](diagrams/guides/choose-a-scan.svg)](diagrams/guides/choose-a-scan.svg)

[Browse the illustrated guides](diagrams/guides.md) · [All diagrams](diagrams/README.md) · [Compare reports](reference/cli/output.md)

| Target | Command | What to check |
| --- | --- | --- |
| [TLS and STARTTLS](how-to/scan-tls.md) | [`scan tls`](reference/cli/tls.md) | Negotiated group, accepted cipher suites, certificate chain and [server name](how-to/scan-ip-with-sni.md) |
| [SSH and SFTP](how-to/scan-ssh.md) | [`scan ssh`](reference/cli/ssh.md) | Key exchange, host keys, ciphers and MACs offered before login |
| [IKE gateway](how-to/scan-ike.md) | [`scan ike`](reference/cli/ike.md) | [Confirmed IKEv1 exposure](quscore-methods.md#7-ikev1-exposure), replies and rejected proposals |
| [Mail domain](how-to/scan/masterclass/dns-security.md) | [`scan dns`](reference/cli/dns.md) | [Published controls](explanation/dns-evidence.md), [DNSSEC](explanation/dnssec.md) and [SMTP DANE](explanation/smtp-dane.md) |
| [Email](how-to/scan/masterclass/email-security.md) | [`scan email`](reference/cli/email.md) | [Domain policy](explanation/email-policy.md), [SMTP transport](reference/cli/smtp.md), signatures or [saved receipts](reference/cli/saved-email.md) |
| [X.509 certificates](how-to/sample-output.md#5-compare-certificate-and-tls-results) | [`scan cert`](reference/cli/cert.md) | Public keys, signatures, validity and permitted use |
| Public wallet | [`scan wallet`](reference/cli/wallet.md) | Address type, public account details and [provider evidence](explanation/wallet-evidence.md) |
| Directory | [`scan dir`](reference/cli/artifacts.md#directory-input) | Cryptographic files in a local tree |
| Container image | [`scan image`](reference/cli/artifacts.md#image-reference-and-access) | Cryptographic files packaged in an OCI image |

[Compare scanner scopes](reference/scan-scope.md) · [Choose a DNS, email or STARTTLS check](reference/cli/email.md#choose-the-mail-check)

## 2. Read and share results

**BadSSL lost 80 points for three kinds of legacy cryptography.** The [saved TLS offer](samples/tls/badssl.com.cdx.json) earned 478 points before deductions. QuReddy counted each category once, even when several cipher suites triggered the same finding.

| What the server accepted | Deduction | Running score |
| --- | ---: | ---: |
| Deprecated TLS versions | −20 | 458 |
| 3DES | −35 | 423 |
| Static RSA | −25 | **398 (F)** |

[Sample PDF](samples/tls/badssl.com.pdf) · [Score breakdown](quscore.md#badssl-398-f) · [CycloneDX CBOM](samples/tls/badssl.com.cdx.json)

[![BadSSL TLS report. QuScore 398 (F). The server accepted TLS 1.0 and 3DES. The report recommends disabling 3DES and requiring TLS 1.3 with hybrid key exchange. Open the two-page PDF.](images/badssl-report-summary.png)](samples/tls/badssl.com.pdf)

Explore the [certificate and algorithm graph](images/badssl-kryptonite-graph.png) from an [earlier BadSSL scan](how-to/sample-output.md#4-save-a-cbom-in-crypt).

- **Assess future decryption risk.** [Harvest now, decrypt later](explanation/hndl.md)
  uses one delivery to explain how hybrid transport and an RSA signature can coexist.
- **Interpret a grade.** [Compare the recorded scores](diagrams/README.md#quscore-examples)
  and follow each diagram to its evidence. [QuScore](quscore.md) explains the
  scale, grade limits and deductions. Check the [scoring rules](quscore-methods.md)
  for your assessment or [verify a saved result](quscore-usage.md).
- **Explain a missing grade.** [Replay a DNS snapshot](how-to/read-dns-report.md)
  and compare [a measured zero with a gap](explanation/dns-score.md#a-zero-and-a-gap).
- **Trace a finding.** [Match a finding across reports](how-to/trace-a-finding.md) or look up [registry guidance and CWE mappings](reference/json-schema.md#finding-registry)
  and follow the evidence IDs in [native JSON](reference/json-schema.md).
- **Automate a decision.** Check the [exit code](reference/exit-codes.md),
  [failure category](reference/failure-categories.md) and [coverage in CI](how-to/json-output-for-ci.md).
- **Share a report.** Choose an [output format](reference/cli/output.md),
  [import findings into DefectDojo](how-to/sample-output.md) or
  [generate a CycloneDX CBOM](how-to/generate-a-cbom.md) and [open it in CRYPT](how-to/sample-output.md#4-save-a-cbom-in-crypt).

The [masterclasses](masterclasses/README.md) follow a BadSSL finding, a signed mail
delivery and three IKE replies from observation to report.

## 3. How QuReddy works

- **Trace a request.** Start with the [architecture map](architecture/README.md)
  and follow [dispatch and collection](architecture/application-deep-dive.md).
- **Understand a result.** Use the [data model](architecture/data-model.md)
  and [scan identity](architecture/scan-identity.md) to resolve references.
- **Follow a decision.** See how [assessment](architecture/assessment.md)
  interprets observations and how [publication](architecture/report-publication.md)
  turns a result into files.

For bug reports and suggestions, see [Contributing to QuReddy](../CONTRIBUTING.md).
Maintainers can find development and release procedures in [Engineering](engineering/README.md).
