# How-to guides

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/branding/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/branding/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md)

[Install the CLI](install.md) or [run it with Docker](docker.md). For a guided first run, start with [one certificate](../tutorials/your-first-scan.md).

## Contents

1. [Guides](#guides)
2. [Choose a report](#choose-a-report)

## Guides

| Task | Guide |
| --- | --- |
| Audit a mail domain | [Check DNS policy](../reference/cli.md#mail-domain-dns), [configure DNSSEC validation](../scanners/email/profiles.md#use-a-trusted-dns-validator) and [interpret TLSA](../scanners/dns/evidence.md#reading-smtp-dane-coverage) |
| Investigate a delivery | [Read the original message](../masterclasses/email-security.md#2-verify-a-message-and-change-one-line), [collect mail from an inbox](../masterclasses/email-security.md#5-collect-an-original-from-an-inbox) or [check one SMTP connection](../masterclasses/email-security.md#check-a-live-smtp-connection) |
| Examine a service | [TLS and STARTTLS](../scanners/tls/README.md), [IP with a custom SNI](../scanners/tls/custom-sni.md), [SSH and SFTP](../scanners/ssh/README.md) or [IKE](../scanners/ike/README.md) |
| Inventory files | [Certificate examples](sample-output.md#5-compare-certificate-and-tls-results), [directories](../reference/cli.md#7-qureddy-scan-dir) and [container images](../reference/cli.md#8-qureddy-scan-image) |
| Check a public wallet | [Choose an address and an indexer](../reference/cli.md#6-qureddy-scan-wallet) |
| Automate a scan | [Read JSON in CI](json-output-for-ci.md) or [generate a CBOM](generate-a-cbom.md) |
| Review and share results | [Read sample output](sample-output.md), [use a GUI](run-with-a-gui.md) or [compare examples](use-cases.md) |

For a complete mail investigation, the [email security masterclass](../masterclasses/email-security.md)
follows a signed message through verification, reporting and import.

## Choose a report

```mermaid
flowchart TD
    accTitle: Choose a report for the next task
    accDescr: A native scan can supply full JSON evidence for automation, a CycloneDX inventory for asset review and Nuclei events for a finding tracker.
    Scan["One native scan"]:::focus --> Review["Automate a check"]
    Scan --> Assets["Inventory assets"]
    Scan --> Track["Track findings"]
    Review --> JSON["Native JSON"]:::result
    Assets --> CBOM["CycloneDX CBOM"]:::result
    Track --> Nuclei["Nuclei JSONL"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```
