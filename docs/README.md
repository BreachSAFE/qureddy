# Scan with QuReddy and interpret the results

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../README.md) › Documentation

Start with [your first scan](getting-started/first-scan.md) or open the [BadSSL report](#2-read-and-share-results) to see why a server with a verified certificate chain scored 398 (F).

## Contents

1. [Choose a scan](#1-choose-a-scan)
2. [Read and share results](#2-read-and-share-results)
3. [How QuReddy works](#3-how-qureddy-works)

| Start here | What you’ll find |
| --- | --- |
| [Getting started](getting-started/README.md) | Install with Docker or a signed package and verify your first result |
| [Scans](scans/README.md) | Choose the right input for each of the nine commands |
| [Reports](reports/README.md) | Check a QuScore, compare configurations and export evidence |
| [Masterclasses](masterclasses/README.md) | Work through TLS, DNS, email, IPsec and product architecture with recorded evidence |
| [Architecture](architecture/README.md) | Follow the path from input to collector, assessment and report |
| [Concepts](concepts/README.md) | Understand hybrid key exchange, signatures, DNSSEC and threat models |
| [Reference](reference/README.md) | Look up [CLI flags](reference/cli.md), fields, exit codes and [standards](reference/standards.md) |
| [Engineering](engineering/README.md) | Develop a scanner, verify an export or prepare a release |

## 1. Choose a scan

Start with the target. A service scan shows what a client can negotiate
or what the server offers. A file inventory shows what ships on disk or
inside an image. [QuScore](reports/quscore.md) explains which results earn a grade.

[![QuReddy checks TLS, SSH, IKE, DNS, email, certificates and public wallets. TLS, SSH, confirmed IKEv1 exposure, DNS, email and individual certificates can earn a QuScore. Directory and image scans return CycloneDX inventories.](diagrams/guides/choose-a-scan.svg)](diagrams/guides/choose-a-scan.svg)

[Browse the illustrated guides](diagrams/guides.md) · [All diagrams](diagrams/README.md) · [Compare reports](reference/cli/output.md)

| Target | Command | What to check |
| --- | --- | --- |
| [TLS and STARTTLS](scans/tls.md) | [`scan tls`](reference/cli/tls.md) | Negotiated group, accepted cipher suites, certificate chain and [server name](scans/tls-sni.md). [Trace a request through a gateway](masterclasses/tls-policy-lab.md) |
| [SSH and SFTP](scans/ssh.md) | [`scan ssh`](reference/cli/ssh.md) | Key exchange, host keys, ciphers and MACs offered before login |
| [IKE gateway](scans/ike.md) | [`scan ike`](reference/cli/ike.md) | [Confirmed IKEv1 exposure](reports/quscore-methods.md#7-ikev1-exposure), replies and rejected proposals |
| [Mail domain](scans/dns.md) | [`scan dns`](reference/cli/dns.md) | [Published controls](concepts/dns-evidence.md), [DNSSEC](concepts/dnssec.md) and [SMTP DANE](concepts/smtp-dane.md) |
| [Email](scans/email.md) | [`scan email`](reference/cli/email.md) | [Domain policy](concepts/email-policy.md), [SMTP transport](reference/cli/smtp.md), signatures or [saved receipts](reference/cli/saved-email.md) |
| [X.509 certificates](scans/certificates.md) | [`scan cert`](reference/cli/cert.md) | Public keys, signatures, validity and permitted use |
| [Public wallet](scans/wallet.md) | [`scan wallet`](reference/cli/wallet.md) | Address type, public account details and [provider evidence](concepts/wallet-evidence.md) |
| [Directory](scans/files-and-images.md) | [`scan dir`](reference/cli/artifacts.md#directory-input) | Cryptographic files in a local tree |
| [Container image](scans/files-and-images.md) | [`scan image`](reference/cli/artifacts.md#image-reference-and-access) | Cryptographic files packaged in an OCI image |

[Compare scanner scopes](reference/scan-scope.md) · [Choose a DNS, email or STARTTLS check](reference/cli/email.md#choose-the-mail-check)

## 2. Read and share results

**BadSSL lost 80 points for three kinds of legacy cryptography.** The [saved TLS offer](samples/tls/badssl.com.cdx.json) earned 478 points before deductions. QuReddy counted each category once, even when several cipher suites triggered the same finding.

| What the server accepted | Deduction | Running score |
| --- | ---: | ---: |
| Deprecated TLS versions | −20 | 458 |
| 3DES | −35 | 423 |
| Static RSA | −25 | **398 (F)** |

[Sample PDF](samples/tls/badssl.com.pdf) · [Score breakdown](reports/quscore.md#badssl-398-f) · [CycloneDX CBOM](samples/tls/badssl.com.cdx.json)

[![BadSSL TLS report. QuScore 398 (F). The server accepted TLS 1.0 and 3DES. The report recommends disabling 3DES and requiring TLS 1.3 with hybrid key exchange. Open the two-page PDF.](images/badssl-report-summary.png)](samples/tls/badssl.com.pdf)

Explore the [certificate and algorithm graph](images/badssl-kryptonite-graph.png) from an [earlier BadSSL scan](reports/sample-output.md#4-save-a-cbom-in-crypt).

- **Assess future decryption risk.** [Harvest now, decrypt later](concepts/hndl.md)
  uses one delivery to explain how hybrid transport and an RSA signature can coexist.
- **Interpret a grade.** [Compare the recorded scores](diagrams/README.md#quscore-examples)
  and follow each diagram to its evidence. [QuScore](reports/quscore.md) explains the
  scale, grade limits and deductions. Check the [scoring rules](reports/quscore-methods.md)
  for your assessment or [verify a saved result](reports/quscore-usage.md).
- **Explain a missing grade.** [Replay a DNS snapshot](scans/dns.md)
  and compare [a measured zero with a gap](concepts/dns-score.md#a-zero-and-a-gap).
- **Trace a finding.** [Match a finding across reports](reports/trace-a-finding.md) or look up [registry guidance and CWE mappings](reference/json-schema.md#finding-registry)
  and follow the evidence IDs in [native JSON](reference/json-schema.md).
- **Automate a decision.** Check the [exit code](reference/cli/diagnostics.md#process-status),
  [failure category](reference/failure-categories.md) and [coverage in CI](reports/ci.md).
- **Share a report.** Choose an [output format](reference/cli/output.md),
  [import findings into DefectDojo](reports/sample-output.md) or
  [generate a CycloneDX CBOM](reports/cbom.md) and [open it in CRYPT](reports/sample-output.md#4-save-a-cbom-in-crypt).

The [TLS security architecture paper](masterclasses/tls-security.md)
examines nation-state interception, exposure to future quantum decryption
and the evidence needed to enforce hybrid TLS at the edge and origin.
The [other masterclasses](masterclasses/README.md) trace a BadSSL finding,
a signed mail delivery and three IKE replies.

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
