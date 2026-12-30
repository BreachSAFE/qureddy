# How-to guides

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md)

[Install the CLI](../getting-started/install.md) or [run it with Docker](../getting-started/docker.md).
For a first run, [grade a bundled certificate](../getting-started/first-scan.md)
and trace its points to the public key. To work without an installation,
[open a saved delivery report](../reports/html-and-pdf.md#1-open-a-saved-report)
or [compare two PostgreSQL scans](../reports/compare-scans.md#3-compare-two-scans).

## Contents

1. [Guides](#guides)
2. [Choose a report](#choose-a-report)

## Guides

| Task | Guide |
| --- | --- |
| Explain why a completed scan shows a provisional score | [Read a DNS report](dns.md) |
| Match a finding across exports | [Trace a finding from JSON to a downstream tool](../reports/trace-a-finding.md) |
| Audit a mail domain | [DNS security masterclass](../masterclasses/dns-security.md) · [Check DNS policy](../reference/cli/dns.md#mail-domain-dns), [configure DNSSEC validation](../reference/email-profiles.md#use-a-trusted-dns-validator) and [interpret TLSA](../concepts/smtp-dane.md#reading-smtp-dane-coverage) |
| Investigate a delivery | [Read the original message](../masterclasses/email-security.md#2-verify-a-message-and-change-one-line), [collect mail from an inbox](../masterclasses/email-security.md#5-collect-an-original-from-an-inbox) or [check one SMTP connection](../masterclasses/email-security.md#check-a-live-smtp-connection) |
| Examine a service | [TLS and STARTTLS](tls.md), [IP with a custom SNI](tls-sni.md), [SSH and SFTP](ssh.md) or [IKE](ike.md) |
| Inventory files | [Certificate examples](../reports/sample-output.md#5-compare-certificate-and-tls-results), [directories](../reference/cli/artifacts.md#directory-input) and [container images](../reference/cli/artifacts.md#image-reference-and-access) |
| Check a public wallet | [Choose an address and an indexer](../reference/cli/wallet.md) |
| Automate a scan | [Read JSON in CI](../reports/ci.md) or [generate a CBOM](../reports/cbom.md) |
| Review and share results | [Read sample output](../reports/sample-output.md), [use a GUI](../reports/html-and-pdf.md) or [compare examples](../reports/compare-scans.md) |

For a complete mail investigation, the [email security masterclass](../masterclasses/email-security.md)
follows a signed message through verification, reporting and import.

## Choose a report

| Task | Format | Example |
| --- | --- | --- |
| Check a grade and its limits | Rich | [Read the terminal assessment](../reports/quscore-usage.md#1-read-the-terminal-output) |
| Share a report | PDF or HTML | [Compare three TLS reports](../reports/quscore.md#4-what-do-the-reports-show) |
| Trace a finding to its evidence | JSON | [Read fields with jq](../reports/ci.md#4-read-fields-with-jq) |
| Import findings into DefectDojo | Nuclei JSONL | [Create import files](../reports/sample-output.md#3-create-files-for-import) |
| Review cryptographic assets | CycloneDX CBOM | [Generate and validate a CBOM](../reports/cbom.md) |

Request multiple formats in one scan to keep the results comparable.
[See where each report gets its data](../images/report-outputs.svg)
or [compare filenames and CLI options](../reference/cli/output.md).
