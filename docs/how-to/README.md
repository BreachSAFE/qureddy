# How-to guides

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md)

Goal-oriented recipes ([Diátaxis](https://diataxis.fr/how-to-guides/)): each page solves one
specific task. Return to [the documentation index](../README.md).

## Contents

1. [Guides](#guides)

## Guides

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

1. [Run QuReddy with Docker](docker.md)
2. [Install and troubleshoot QuReddy](install.md)
3. [How to scan a TLS endpoint](scan-tls.md)
4. [How to scan an SSH / SFTP endpoint](scan-ssh.md)
5. [Scan an IKE endpoint](scan-ike.md)
6. [Scan an IP target with a custom SNI](scan-ip-with-sni.md)
7. [How to generate a CBOM](generate-a-cbom.md)
8. [Use cases and live examples](use-cases.md)
9. [Capture machine-readable output for CI](json-output-for-ci.md)
10. [Run QuReddy with a GUI](run-with-a-gui.md)
11. [Read sample output and create files for import](sample-output.md)
12. [Email security masterclass](scan/masterclass/email-security.md)
